const assert = require('node:assert/strict'), vm = require('node:vm');
let input = '';
process.stdin.on('data', value => input += value);
process.stdin.on('end', async () => {
  const {code, settings_code, fixture, unbound_model} = JSON.parse(input), nodes = new Map(), listeners = new Map(), timers = new Map(), requests = [];
  let serial = 0, failure = false, hold = null;
  const model = {model: 'Synthetic saved model', message: 'Synthetic saved model · version aaaaaaaaaaaa.', compute_mode: 'cpu', options: [],
    updated_at: null, last_response_at: null, last_attempt_at: null, response_ms: null,
    loaded: true, memory_bytes: 1024, vram_bytes: 0, selection_state: 'saved',
    response_test: {state: 'passed', model: 'Synthetic saved model', message: 'Synthetic completed reply.', selection_saved: true,
      compute_mode: 'cpu', started_at: '2026-11-11T12:00:00Z', finished_at: '2026-11-11T12:00:01Z',
      duration_ms: 1000, error_code: null, timeout_seconds: 30}};
  let payload = {...fixture, capture: {...fixture.capture, state: 'running'}, model};
  function element() { return {textContent: '', children: [], attributes: {}, dataset: {}, events: {}, value: '', hidden: false,
    setAttribute(key, value) { this.attributes[key] = value; },
    append(...values) { this.children.push(...values); }, replaceChildren(...values) { this.children = values; },
    addEventListener(key, value) { this.events[key] = value; }, querySelectorAll() { return []; },
    contains() { return false; }, focus() {}}; }
  const get = id => { if (!nodes.has(id)) nodes.set(id, element()); return nodes.get(id); };
  const document = {hidden: false, getElementById: get, createElement: element, addEventListener() {}};
  const window = {location: {hash: ''}, addEventListener(type, listener) {
    if (!listeners.has(type)) listeners.set(type, []); listeners.get(type).push(listener);
  }, dispatchEvent(event) { for (const listener of listeners.get(event.type) || []) listener(event); }};
  const tools = [{id: 'core', installed: 'yes'}, {id: 'tshark', installed: 'yes'},
    {id: 'scapy', installed: 'no'}, {id: 'zeek', installed: 'unknown'}];
  let stale = false;
  const context = {document, window, localHudLaunch: {}, heartbeatState: {report: {tools}}, heartbeatStale: () => stale,
    CustomEvent: class { constructor(type, init) { this.type = type; this.detail = init.detail; } },
    TextEncoder, TextDecoder, Uint8Array, AbortController,
    setTimeout(fn, delay) { const id = ++serial; timers.set(id, {fn, delay}); return id; }, clearTimeout(id) { timers.delete(id); },
    fetch: async (path, options) => { requests.push({path, options}); if (hold) await hold;
      if (failure) throw Error('Synthetic read failure');
      return {ok: true, status: 200, headers: {get: () => null}, text: async () => JSON.stringify(payload)}; }};
  vm.runInNewContext(code + settings_code, context);
  await window.megalodonSupportConfiguration.refresh(true);
  assert.equal(get('settings-traffic-summary').textContent, 'Capturing');
  assert.equal(get('settings-model-summary').textContent, 'Local test passed');
  assert.equal(get('settings-apps-summary').textContent, '1 of 3 found');
  const toggle = get('support-model-privacy');
  const visibleLabels = () => ['support-model-saved', 'support-model-status', 'support-model-test-status',
    'startup-model-name', 'settings-model-name', 'ai-local-name'].map(id => get(id).textContent)
    .concat(get('support-model-select').children.map(o => o.textContent)).join(' ');
  const before = requests.length;
  assert.doesNotMatch(visibleLabels(), /Synthetic saved model|aaaaaaaaaaaa/);
  assert.equal(toggle.disabled, false);
  toggle.events.click();
  assert.equal(toggle.textContent, 'Hide model names');
  assert.match(get('support-model-saved').textContent, /Synthetic saved model/);
  assert.match(get('support-model-status').textContent, /aaaaaaaaaaaa/);
  assert.match(get('support-model-test-status').textContent, /Synthetic saved model/);
  assert.doesNotMatch(get('settings-model-name').textContent, /Synthetic saved model/);
  window.dispatchEvent({type:'pagehide'});
  assert.doesNotMatch(visibleLabels(), /Synthetic saved model|aaaaaaaaaaaa/);
  assert.equal(requests.length, before, 'revealing labels never requests a refresh or a test');
  toggle.events.click();
  let release; hold = new Promise(resolve => release = resolve);
  const reading = window.megalodonSupportConfiguration.refresh(true);
  assert.equal(get('settings-traffic-summary').textContent, 'Capturing', 'pending is distinct from a failed observation');
  assert.equal(get('settings-model-summary').textContent, 'Local test passed');
  failure = true; release(); await reading; hold = null;
  assert.equal(toggle.disabled, true);
  assert.equal(toggle.textContent, 'Show model names');
  assert.doesNotMatch(visibleLabels(), /Synthetic saved model|aaaaaaaaaaaa/);
  assert.equal(get('settings-traffic-summary').textContent, 'Unavailable');
  assert.equal(get('settings-model-summary').textContent, 'Unavailable');
  assert.equal(get('settings-model-name').textContent, 'Review saved model', 'a failed observation does not erase the saved preference');
  assert.equal(get('settings-apps-summary').textContent, '1 of 3 found', 'installed-app heartbeat is a separate source');
  for (const id of ['support-config-capture-start', 'support-config-qwen', 'support-model-test']) {
    assert.equal(get(id).disabled, true, id + ' must refuse stale authority');
    await get(id).events.click?.();
  }
  assert.ok(requests.every(request => request.options.method === 'GET'));
  failure = false;
  payload = {...payload, capture: {...payload.capture, state: 'stopped'}, model: {...model, loaded: false,
    response_test: {...model.response_test, state: 'idle'}}};
  await window.megalodonSupportConfiguration.refresh(true);
  assert.equal(get('settings-traffic-summary').textContent, 'Stopped');
  assert.equal(get('settings-model-summary').textContent, 'Not loaded');
  assert.equal(get('settings-apps-detail').textContent, '1 not found · 1 unknown');
  stale = true;
  window.megalodonAppsRefilter();
  assert.equal(get('settings-apps-summary').textContent, 'Status unavailable');
  assert.doesNotMatch(get('settings-apps-detail').textContent, /1 not found/);
  assert.equal(get('settings-traffic-summary').textContent, 'Stopped');
  stale = false;
  tools[2].installed = 'yes';
  window.megalodonAppsRefilter();
  assert.equal(get('settings-apps-summary').textContent, '2 of 3 found');
  for (const hold of [{binding_status: 'UNBOUND'}, {model_state: 'unbound'}, {lifecycle: unbound_model.lifecycle},
      {error_code: 'OWNER_MODEL_BINDING_NOT_RECORDED'}]) {
    payload = {...payload, model: {...model, ...hold}};
    await window.megalodonSupportConfiguration.refresh(true);
    assert.equal(get('settings-model-summary').textContent, 'Analysis paused');
    assert.equal(get('settings-model-name').textContent, 'Review saved model');
  }
  for (const mismatch of [{model: 'Different model'}, {selection_saved: false}, {compute_mode: 'auto'}]) {
    payload = {...payload, model: {...model, response_test: {...model.response_test, ...mismatch}}};
    await window.megalodonSupportConfiguration.refresh(true);
    assert.notEqual(get('settings-model-summary').textContent, 'Local test passed');
    assert.notEqual(get('model-signal-test').textContent, 'Passed');
    assert.doesNotMatch(get('support-model-next').textContent,/test passed/i);
    assert.doesNotMatch(get('support-model-test-status').textContent,/Synthetic completed reply/);
  }
  assert.ok(requests.every(request => request.options.method === 'GET'));
  console.log('Setup summaries preserve pending/read failure/recovery and independent source states');
});
process.on('unhandledRejection', error => { console.error(error); process.exitCode = 1; });
