const vm = require('node:vm');
const assert = require('node:assert/strict');
let input = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', chunk => input += chunk);
process.stdin.on('end', async () => {
  try {
    const {code} = JSON.parse(input), nodes = new Map(), timers = new Map(), listeners = {};
    let timerId = 0, calls = 0;
    function element(tag = '') {
      return {tag, children: [], textContent: '', attrs: {}, className: '',
        append(...items) {this.children.push(...items);},
        replaceChildren(...items) {this.children = items; this.textContent = '';},
        setAttribute(k, v) {this.attrs[k] = v;}, addEventListener() {}};
    }
    const byId = id => {if (!nodes.has(id)) nodes.set(id, element()); return nodes.get(id);};
    const allText = node => node.textContent + ' ' + node.children.map(allText).join(' ');
    const light = element('i'); light.heartbeatTool = 'qwen';
    const detail = element('span'); detail.heartbeatTool = 'qwen';
    const context = {Date, Map, AbortController, workflowToolIds: ['qwen'], byId,
      formatRefreshTime: date => date.toISOString(),
      textNode: (tag, text = '', className = '') => Object.assign(element(tag), {textContent: text, className}),
      document: {visibilityState: 'visible', createElement: element,
        addEventListener(name, fn) {listeners[name] = fn;},
        querySelectorAll(selector) {return selector === '[data-heartbeat-tool]' ? [light]
          : selector === '[data-heartbeat-detail]' ? [detail] : [];}},
      window: {setTimeout(fn, delay) {const id = ++timerId; timers.set(id, {fn, delay}); return id;},
        clearTimeout(id) {timers.delete(id);}},
    };
    const report = () => ({schema: 'megalodon-tool-heartbeat-v1', checked_at: new Date().toISOString(),
      tools: [{id: 'qwen', light: 'green', installed: 'yes', expects_service: true,
        service: 'running', model: 'present', installed_since: '2026-01-01T00:00:00Z'}]});
    const success = async path => {calls++; return {ok: true, status: 200,
      json: async () => path === '/api/heartbeat' ? report() : {tools: [], job: {state: 'idle'}}};};
    context.fetch = success;
    vm.createContext(context); vm.runInContext(code, context, {timeout: 1000});
    const run = value => vm.runInContext(value, context, {timeout: 1000});
    await run('pollHeartbeat()');
    assert.match(light.className, /hb-green/);
    assert.doesNotMatch(detail.textContent, /healthy|installed 1\//i);
    assert.match(detail.textContent, /example qwen2\.5:7b/i);
    assert.match(detail.textContent, /not.*AI readiness/i);
    assert.equal([...timers.values()][0].delay, 60000);
    context.suricata = {id: 'suricata', light: 'grey', installed: 'unknown',
      installed_since: null, expects_service: true, service: 'stopped', model: null};
    run("heartbeatState.byId.set('suricata', suricata)");
    light.heartbeatTool = detail.heartbeatTool = 'suricata';
    run('repaintHeartbeat()');
    assert.match(light.className, /hb-grey/);
    assert.equal(detail.textContent, 'Status unknown');
    assert.doesNotMatch(light.attrs['aria-label'], /installed|healthy|file metadata/i);
    light.heartbeatTool = detail.heartbeatTool = 'qwen';
    context.fetch = async () => {throw Error('private failure detail');};
    await run('pollHeartbeat()');
    assert.match(light.className, /hb-grey/);
    assert.doesNotMatch(light.className, /hb-green|hb-pending/);
    assert.match(light.attrs['aria-label'], /stale/i);
    assert.match(detail.textContent, /stale/i);
    assert.doesNotMatch(detail.textContent, /private failure|healthy/);
    assert.match(allText(byId('hb-summary')), /stale/i);
    assert.doesNotMatch(allText(byId('hb-summary')), /1 .*observed/);
    assert.equal(timers.size, 1);
    const initialRetry = [...timers.values()][0];
    assert.equal(initialRetry.delay, 5000);
    for (let i = 0; i < 8; i++) await run('pollHeartbeat()');
    assert.equal([...timers.values()][0].delay, 60000);
    context.fetch = success;
    await run('pollHeartbeat()');
    assert.match(light.className, /hb-green/);
    assert.equal(run('heartbeatState.failed'), false);
    assert.equal([...timers.values()][0].delay, 60000);
    context.fetch = async path => {
      if(path === '/api/install') throw Error('installer unavailable');
      return success(path);
    };
    await run('pollHeartbeat()');
    assert.equal(run('heartbeatState.failed'), false, 'Installer failure must not discard successful tool observations');
    assert.equal(run('heartbeatState.catalogFailed'), true);
    assert.equal(run('heartbeatState.managementEnabled'), false);
    assert.match(light.className, /hb-green/);
    assert.match(byId('tool-management-status').textContent, /Install status unavailable/);
    context.fetch = async path => {
      if(path === '/api/heartbeat') throw Error('observation unavailable');
      return success(path);
    };
    await run('pollHeartbeat()');
    assert.equal(run('heartbeatState.failed'), true);
    assert.equal(run('heartbeatState.catalogFailed'), false);
    assert.match(light.className, /hb-grey/);
    context.fetch=success;await run('pollHeartbeat()');
    for (const checked_at of ['not-a-date', '2000-01-01T00:00:00Z', '2999-01-01T00:00:00Z']) {
      context.bad = {...report(), checked_at};
      assert.throws(() => run('validHeartbeat(bad)'), /Expired/);
    }
    context.document.visibilityState = 'hidden';
    const before = calls;
    await run('pollHeartbeat()');
    assert.equal(calls, before);
    assert.equal(timers.size, 0);
    context.document.visibilityState = 'visible';
    listeners.visibilitychange();
    assert.equal(timers.size, 1, 'A briefly hidden tab resumes its normal polling timer');
    run('heartbeatState.report.checked_at = "2000-01-01T00:00:00Z"; repaintHeartbeat();');
    assert.match(light.className, /hb-grey/);
    assert.match(detail.textContent, /stale/i);
    const releases = [];
    context.fetch = path => {calls++; return new Promise(resolve => {releases.push(() => resolve({
      ok: true, status: 200, json: async () => path === '/api/heartbeat' ? report() : {tools: [], job: {state: 'idle'}},
    }));});};
    const pending = run('pollHeartbeat()');
    const pendingCalls = calls;
    context.document.visibilityState = 'hidden';
    listeners.visibilitychange();
    context.document.visibilityState = 'visible';
    listeners.visibilitychange();
    await run('pollHeartbeat()');
    assert.equal(calls, pendingCalls, 'Only one poll may be in flight');
    releases.forEach(release => release());
    await pending;
    assert.equal(run('heartbeatState.polling'), false);
    assert.equal(timers.size, 1);
    // A visibility change must not orphan a timer or overwrite a shorter deadline.
    const toggle = () => {
      context.document.visibilityState = 'hidden';
      listeners.visibilitychange();
      assert.equal(timers.size, 0);
      context.document.visibilityState = 'visible';
      listeners.visibilitychange();
    };
    const now = Date.now();
    context.Date = class extends Date { static now(){return now;} };
    run("heartbeatState.lastAt = Date.now() - 1000; heartbeatState.job = {state:'running'}");
    toggle();
    assert.equal([...timers.values()][0].delay, 1000);
    run("heartbeatState.job = null; heartbeatState.catalogFailed = true");
    toggle();
    assert.equal([...timers.values()][0].delay, 4000);
    run("heartbeatState.catalogFailed = false");
    toggle();
    assert.equal([...timers.values()][0].delay, 59000);
    context.Date = Date;
    // First observation, malformed history and stale reports are not changes.
    const stamp = seconds => new Date(Date.now() - seconds * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');
    const entry = (light, ago) => ({light, at: stamp(ago)});
    const recent = [entry('red', 40), entry('amber', 30), entry('green', 5)];
    const older = [entry('green', 50), entry('grey', 20)];
    context.history = {since: stamp(70), tools: {qwen: {changes: recent}, suricata: {changes: older}}};
    const beforeHistory = calls;
    run("heartbeatState.report.history = history; heartbeatState.byId.set('suricata', suricata)");
    const changes = () => JSON.parse(run("JSON.stringify(recentAppChanges(['suricata', 'qwen']))"));
    assert.deepEqual(changes().map(x => [x.id, x.from, x.to]),
      [['qwen','amber','green'], ['suricata','green','grey']]);
    assert.equal(changes()[0].at, recent[2].at);
    context.history.tools.suricata.changes = [older[1]];
    assert.equal(changes().length, 1);
    for (const invalid of [
      [], [null, recent[2]], [entry('green', 20), recent[2]], [entry('grey', 80), recent[2]],
      [entry('red', 3), recent[2]], [entry('amber', 8), entry('green', -600)],
      [entry('red', 10), entry('grey', 2)], [{light:'amber', at:'invalid'}, recent[2]],
      [entry('toString', 9), recent[2]], Array(7).fill(recent[2])
    ]) {
      context.history.tools.qwen.changes = invalid;
      assert.equal(changes(), null, 'unusable history is not a clean bill of health');
      assert.doesNotThrow(() => run("heartbeatText(heartbeatState.byId.get('qwen'))"));
    }
    context.history.tools.qwen.changes = [recent[2]];
    assert.deepEqual(changes(), []);
    context.history.tools.qwen.changes = recent;
    run('heartbeatState.failed = true');
    assert.equal(changes(), null);
    run('heartbeatState.failed = false');
    assert.equal(changes().length, 1);
    assert.equal(calls, beforeHistory, 'reviewing changes makes no requests');
    // One minute of failed observation reads with forty brief tab switches.
    let elapsed = 0;
    context.Date = class extends Date { static now() {return now + elapsed;} };
    const reads = [], observedAt = run('heartbeatState.report.checked_at');
    context.fetch = async path => {
      reads.push([elapsed, path, context.document.visibilityState]);
      throw Error('unavailable');
    };
    await run('pollHeartbeat()');
    for (let i = 0; i < 40; i++) {
      assert.equal(timers.size, 1);
      const [[id, timer]] = timers;
      const hideAt = elapsed + 1000;
      if (timer.delay <= 1000) {
        elapsed += timer.delay;
        timers.delete(id);
        await timer.fn();
      }
      elapsed = hideAt;
      context.document.visibilityState = 'hidden';
      listeners.visibilitychange();
      assert.equal(timers.size, 0);
      elapsed += 500;
      context.document.visibilityState = 'visible';
      listeners.visibilitychange();
      await new Promise(setImmediate);
    }
    assert.equal(reads.length, 12, 'tab returns must respect the failed heartbeat retry delay');
    assert.deepEqual(reads, [0, 5000, 15000, 35000].flatMap(t =>
      ['/api/heartbeat', '/api/install', '/api/support-apps'].map(path => [t, path, 'visible'])));
    assert.equal(run('heartbeatState.report.checked_at'), observedAt);
    assert.equal(run('heartbeatStale()'), true);
    assert.match(light.className, /hb-grey/);
    assert.equal([...timers.values()][0].delay, 15000);
    // A running job still needs its status check even if heartbeat reads fail.
    context.fetch = async path => {
      if (path === '/api/heartbeat') throw Error('unavailable');
      return {ok: true, json: async () => ({tools: [], job: {state: 'running'}})};
    };
    await run('pollHeartbeat()');
    elapsed += 500;
    toggle();
    assert.equal([...timers.values()][0].delay, 1500);
    // A deliberate refresh is independent of automatic retry deadlines.
    let forced = 0;
    context.fetch = async (path, options) => {
      if (path === '/api/heartbeat' && options.headers['X-Megalodon-Refresh'] === '1') forced++;
      return success(path);
    };
    await run('pollHeartbeat(true)');
    assert.equal(forced, 1);
    assert.equal(run('heartbeatStale()'), false);
    assert.equal(run('heartbeatState.failures'), 0);
    assert.equal(timers.size, 1);
    assert.equal([...timers.values()][0].delay, 60000);
    // A stalled poll can time out while hidden. Resume from its settlement.
    context.fetch = (_, {signal}) => new Promise((resolve, reject) =>
      signal.addEventListener('abort', () => reject(Error('timeout')), {once: true}));
    const stalled = run('pollHeartbeat()');
    context.document.visibilityState = 'hidden';
    listeners.visibilitychange();
    assert.equal(timers.size, 3);
    elapsed += 5000;
    for (const timer of timers.values()) {
      assert.equal(timer.delay, 5000);
      timer.fn();
    }
    await stalled;
    assert.equal(timers.size, 0);
    elapsed += 1000;
    context.document.visibilityState = 'visible';
    listeners.visibilitychange();
    assert.equal(timers.size, 1);
    assert.equal([...timers.values()][0].delay, 4000);
    assert.equal(run('heartbeatStale()'), true);
    process.stdout.write('heartbeat observation checks passed\n');
  } catch (error) {process.stderr.write(error.stack + '\n'); process.exitCode = 1;}
});
