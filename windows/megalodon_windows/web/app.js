'use strict';
(() => {
  const el = id => document.getElementById(id);
  const ROOMS = [['hud','HUD'],['findings','Findings'],['guardian','Guardian'],['sensors','Sensors'],['setup','Setup'],['reports','Reports'],['evidence','Evidence'],['intel','INTEL'],['help','Help']];
  let state = null, room = 'hud', busy = false, lost = false;

  // Text only. Names from Windows are data and are never read as markup.
  function h(tag, attributes, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(attributes || {})) {
      if (value === undefined || value === null || value === false) continue;
      if (key === 'on') node.addEventListener('click', value);
      else if (key === 'width') node.style.width = value;
      else if (key === 'height') node.style.height = value;
      else node.setAttribute(key, value === true ? '' : value);
    }
    node.append(...children.flat().filter(child => child !== null && child !== undefined && child !== false && child !== '').map(asNode));
    return node;
  }
  const asNode = child => child instanceof Node ? child : document.createTextNode(String(child));
  const drawn = new Map();
  // Redraw a part only when its data changed, so focus, scrolling and selection survive each reading.
  function part(id, key, make) {
    const text = JSON.stringify(key);
    if (drawn.get(id) === text) return;
    drawn.set(id, text);
    const box = el(id), active = document.activeElement;
    const mark = active && box.contains(active) ? active.dataset.key : '';
    box.replaceChildren(...[make()].flat(Infinity).filter(Boolean));
    if (mark) [...box.querySelectorAll('[data-key]')].find(node => node.dataset.key === mark)?.focus({preventScroll:true});
  }
  const chip = (text, tone) => h('span', {class:'w-chip', 'data-tone':tone}, text);
  const count = value => typeof value === 'number' ? value.toLocaleString() : '—';
  const plural = (n, one, many) => count(n) + ' ' + (n === 1 ? one : many || one + 's');
  function size(value, tail = '') {
    if (typeof value !== 'number') return '—';
    let i = 0;
    while (value >= 1024 && i < 4) { value /= 1024; i++; }
    return (i && value < 100 ? value.toFixed(1) : Math.round(value)) + ' ' + ['B','KB','MB','GB','TB'][i] + tail;
  }
  // The Windows log rows use a 24-hour clock, so everything here does too.
  const time = seconds => new Date(seconds * 1000).toLocaleTimeString([], {hour:'2-digit', minute:'2-digit', second:'2-digit', hourCycle:'h23'});
  const timeOptions = {dateStyle:'medium', timeStyle:'medium', hourCycle:'h23'};
  const moment = date => date.toLocaleString([], timeOptions);
  const sameDay = seconds => new Date(seconds * 1000).toDateString() === new Date().toDateString();
  const stampText = value => { const d = new Date(value); return Number.isNaN(d.getTime()) ? 'Unknown' : d.toLocaleString([], {dateStyle:'medium', timeStyle:'short', hourCycle:'h23'}); };
  const days = value => (Date.now() - new Date(value).getTime()) / 864e5;
  function ago(seconds) {
    const s = Math.max(0, Math.round(Date.now() / 1000 - seconds));
    return s < 90 ? 'just now' : s < 5400 ? Math.round(s / 60) + ' minutes ago' : Math.round(s / 3600) + ' hours ago';
  }

  let toastTimer = 0;
  function toast(text, bad) {
    if (!text) return;
    const box = el('w-toast');
    box.textContent = text; box.dataset.tone = bad ? 'bad' : 'good'; box.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { box.hidden = true; }, 7000);
  }
  async function act(name, value) {
    if (busy) return false;
    busy = true;
    try {
      const reply = await fetch('/act', {method:'POST', headers:{'Content-Type':'application/json', 'X-Megalodon-Action':'1'},
        body:JSON.stringify({do:name, with:value ?? null})});
      const data = await reply.json();
      toast(data.error || data.message, !reply.ok);
      return reply.ok;
    } catch { toast('MEGALODON did not answer. If this window stays stuck, close it and open it from Start.', true); return false; }
    finally { busy = false; }
  }
  const button = (text, name, value, main) => h('button', {type:'button', class:'w-btn' + (main ? ' w-main' : ''),
    'data-key':name + (value ?? ''), on:() => act(name, value)}, text);
  const link = (text, href) => h('a', {class:'w-btn', href}, text);

  // ---- Data helpers -------------------------------------------------------
  const live = () => state?.mode === 'live';
  const rows = tab => state?.rows?.[tab] || [];
  const outside = () => rows('connections').filter(r => r.state === 'Established' && r.scope !== 'Loopback');
  function tally(list, key) {
    const map = new Map();
    for (const item of list) map.set(key(item), (map.get(key(item)) || 0) + 1);
    return [...map].sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0])));
  }
  const RANK = {CRITICAL:0, HIGH:1, MEDIUM:2, LOW:3, INFO:4};
  const TONE = {CRITICAL:'bad', HIGH:'bad', MEDIUM:'warn', LOW:'warn', INFO:''};
  const NAME = {CRITICAL:'Critical', HIGH:'High', MEDIUM:'Medium', LOW:'Low', INFO:'For information'};
  const WORDS = {
    'New TCP listener':['An app started waiting for connections on this port.', 'Check that you know the app and expected it to accept connections.', 'A listener does not show that another device can reach it. Windows Firewall may block it.'],
    'Wider bind':['An app that listened in one place now listens on more of this PC’s addresses.', 'If only this PC should use it, look for a setting such as “listen on localhost” in the app.', 'This shows where the app listens, not whether anyone connected.'],
    'Listener app changed':['A different app now holds this port.', 'Check that the new app is one you installed or updated.', 'An ordinary update or restart can look the same.'],
    'Possible AI service bind':['A port often used by local AI tools is open on this PC.', 'If other devices should not use your models, keep the tool on 127.0.0.1.', 'The match can come from the port number alone.'],
    'Possible ADB bind':['A port used by Android debugging is open.', 'Turn off wireless debugging if you are not using it.', 'The match can come from the port number alone.'],
    'First connection for app':['This app opened its first connection since this window started watching.', 'Nothing to do if you know the app. If not, search for its name and look at its address in INTEL.', 'New to this session does not mean new to this PC, and does not show who started the connection.'],
    boot:['Traffic matched a published warning pattern.', 'Look at how often it repeats, then check the protection log for any action at the same time.', 'A shared pattern cannot identify a sender, a login or a block. Only the newest 20 alerts are kept.'],
    ssh:['Something may be knocking on the remote-login port (22) of this PC.', 'Open Listeners and check whether port 22 is open. Compare source-side records before attributing a retry.', 'The current list cannot show whether the port was open earlier, or whether a login worked.'],
    packet:['While you were inspecting, traffic matched a published warning pattern.', 'Look up the other address, then find the app that was using it in Evidence.', 'A match is a lead. Encrypted content was not read.'],
    block:['Defender stopped a connection to an address or site with a bad reputation.', 'Open Windows Security → Protection history to see which app it was.', 'Windows does not give this window the app or the site.'],
    CANARY_READ:['Someone or something opened a decoy file that nobody has a reason to open.', 'Ask whether it was you or someone who shares this PC. If not, follow the steps in Guardian.', 'A virus scan, a backup or a preview can open it too. Windows does not say who did.'],
    CANARY_MODIFIED:['A decoy file was changed. Ransomware changes every file it finds.', 'If it was not you, take this PC off the network now and open Guardian.', 'This does not show which app did it.'],
    CANARY_REMOVED:['A decoy file was deleted, moved or renamed. Ransomware often renames what it encrypts.', 'If it was not you, take this PC off the network now and open Guardian.', 'This does not show which app did it.'],
    leftover_name:['Something that starts with Windows uses a name that a password stealer is known to use.', 'Do not open it. Run a full scan in Windows Security, and change your passwords from another device unless you know what it is.', 'A name alone proves nothing. Another program could use the same one.'],
    leftover_temporary:['Something that starts with Windows lies in a folder for temporary files. Installed apps rarely do that.', 'Check whether you installed or updated something in the last day. If not, run a full scan in Windows Security before you remove it.', 'An installer that waits for a restart can look the same.'],
    leftover_discord:['Discord has an extra folder named app. A program placed there runs inside Discord and can take over its account.', 'If you did not add a Discord mod, remove Discord, install it again from discord.com and change its password, which signs out other devices.', 'Discord mods use the same folder. This check does not read what is inside.'],
    theft_chrome:['Chrome refused a program that asked for the key to its saved passwords and cookies.', 'Think about what you ran at that time. If nothing fits, run a full scan in Windows Security and change your passwords from another device.', 'Moving or repairing Chrome may cause it too. The event text is not read here. Event Viewer shows it under Windows Logs, Application.'],
    theft_task:['A scheduled task was made and deleted again within a minute. Password stealers do this to run once with more rights.', 'Check whether an app was installed or updated at that time. If not, run a full scan in Windows Security.', 'Installers and updates do the same. This does not show what the task did.'],
    rule:['MEGALODON added a temporary outbound firewall rule for one address and port.', 'Rules expire after ten minutes. Check which app used that address if it repeats.', 'A rule being added does not show that a packet was dropped.'],
  };
  // The desktop owns endpoint evidence. Boot carries receipt times and rule IDs only.
  function desktopReview(result) {
    const used = new Set(), p = state.protection, inspection = state.inspect;
    for (const group of inspection?.ssh || []) {
      const records = group.records;
      const indices = records.map(e => inspection.offset + e[0]);
      const row = p.rows[indices[0]];
      if (!row || !indices.every(i => p.rows[i]?.[2] === 'SID 2001219' &&
          p.rows[i][4] === row[4] && p.rows[i][5] === row[5])) continue;
      indices.forEach(i => used.add(i));
      const boot = p.groups.find(g => g.sid === 2001219);
      const severity = Math.min(...records.map(e => e[1]));
      const unavailable = lost || state.paused || state.error || !group.fresh;
      const quality = unavailable ? 'No current reading' : group.clock ? 'Timing uncertain' :
        inspection.drops !== 0 ? 'Coverage uncertain' : group.quiet ? 'Quiet window' :
        group.regular ? 'Regular spacing' : 'Under review';
      const span = group.clock ? 'Unknown' : Math.round(records[0][2] - records.at(-1)[2]) + ' s';
      const other = unavailable || p.receipt_issue || !p.boot?.fresh ? 'Unavailable or unreliable' :
        boot ? plural(boot.events.length, 'receipt') + ' for this rule' : 'No match in retained receipts';
      result.push({key:JSON.stringify(['ssh', row[4], row[5], group.rev]), kind:'alert',
        time:group.clock ? 'Check clock' : time(records[0][2]), level:severity === 1 ? 'HIGH' : severity === 2 ? 'MEDIUM' : 'LOW',
        title:'SSH activity · ' + plural(records.length, 'alert'), source:'Desktop inspection',
        who:row[4] + ' → ' + row[5], ssh:{...group, quality, source:row[4], target:row[5]},
        facts:[['Rule', 'SID 2001219 · rev ' + group.rev], ['Retained span', span],
          ['Median alert gap', group.median === null ? 'Unknown' : group.median + ' s'],
          ['Boot monitor', other], ['Remote application', 'Unverified'], ['Login or block', 'Unknown']],
        words:['The selected adapter saw TCP traffic matching the SSH rule. Retries can trigger it. One address may represent different devices over time.',
          group.clock ? 'Compare the sensor clock, UTC offset and receipt times before interpreting gaps.' :
            'Check the listener, then verify the source device and its application logs before attributing a retry.',
          'Boot receipts lack endpoints. Do not add their counts. Neither source proves a login, a compromise, a block or whole-home coverage.']});
    }
    return used;
  }

  function sshPanel(f) {
    const g = f.ssh, events = [...g.records].reverse();
    const issue = g.clock || g.quality.includes('uncertain') || g.quality === 'No current reading';
    const utc = stamp => stamp === null ? 'Unknown' : new Date(stamp * 1000).toISOString().replace('T',' ').slice(0,19);
    const marks = Array(12).fill(0);
    const start = events[0][2], end = events.at(-1)[2];
    const timeline = !g.clock && end > start;
    if (timeline) for (const [, , stamp] of events) marks[Math.min(11, Math.floor(12 * (stamp - start) / (end - start)))]++;
    const peak = Math.max(...marks);
    const note = g.clock ? 'Clock or delivery discrepancy. Reported times below follow record order. Recurrence and resolution are unknown.' :
      g.quality === 'Quiet window' ? 'No repeat for at least three typical gaps and one minute with advancing packet counts. Resolution is unverified.' :
      issue ? 'Incomplete or stale observations. Silence cannot establish recovery.' :
      'Labels count retained alerts, not sessions. The highest retained severity sets priority.';
    return [h('div', {class:'w-case-head'}, chip(NAME[f.level], TONE[f.level]), chip(g.quality, issue ? 'warn' : '')),
      h('h2', {}, f.title),
      h('div', {class:'w-route'}, h('span', {}, h('small', {}, 'SOURCE'), g.source),
        h('b', {}, 'TCP 22 →'), h('span', {}, h('small', {}, 'DESTINATION'), g.target)),
      timeline && h('div', {class:'w-trace'},
        h('div', {class:'w-bars',role:'img','aria-label':'Desktop alerts in 12 equal intervals: ' + marks.join(', ')},
          marks.map(m => h('span', {}, m || '', h('i', {height:(m ? 46*m/peak : 2) + 'px'})))),
        h('div', {}, h('small', {}, utc(start) + ' UTC'), h('small', {}, utc(end) + ' UTC'))),
      h('p', {class:'w-case-note'}, note), facts(f.facts),
      h('details', {class:'w-records',open:el('w-pick').querySelector('.w-records')?.open && el('w-pick').dataset.review === f.key},
        h('summary', {'data-key':'review-log'}, 'Sensor records · oldest received first'),
        h('div', {class:'w-log',tabindex:'0',role:'region','aria-label':'Retained SSH alerts'},
          events.map(([i, level, at]) => (at === null ? 'Time unknown' : utc(at) + ' UTC') + '   ·   severity ' + level + '   ·   ' +
            state.protection.rows[state.inspect.offset + i][3]).join('\n')))];
  }

  function findings(groupDesktop = true) {
    if (!state) return [];
    const order = list => list.sort((a, b) => (RANK[a.level] ?? 5) - (RANK[b.level] ?? 5));
    if (!live()) return order((state.demo?.findings || []).map((f, i) => {
      const words = state.demo.words?.[f[2]];
      return {key:'d' + i, kind:'alert', time:f[0], level:f[1], title:f[2].replaceAll('_', ' ').toLowerCase().replace(/^(syn|dns|icmp|tcp|udp|arp|tls)\b|^./, c => c.toUpperCase()), who:f[3], source:'Demo detector',
        facts:[['Source', f[3]], ['Destination', f[4]], ['Offset', f[0]], ['Rule', f[2]]],
        words:[Array.isArray(words) ? words[0] : words || 'A synthetic example of this rule.', Array.isArray(words) && words[1] || 'Practice reading the facts. Nothing here happened on this PC.', 'This is made-up sample data. It says nothing about your PC.']};
    }));
    const result = [];
    const used = groupDesktop ? desktopReview(result) : new Set();
    for (const g of state.protection?.groups || []) {
      const peak = Math.min(...g.events.map(e => e[1]));
      const level = peak === 1 ? 'HIGH' : peak === 2 ? 'MEDIUM' : 'LOW';
      if (state.protection.receipt_issue) {
        result.push({key:'b' + g.sid, kind:'alert', time:'Check clock', level, title:g.title,
          who:'Background monitor', source:'Boot Suricata', words:WORDS.boot,
          facts:[['Signature',g.sid],['Kept alerts',g.events.length],['Timing','Receipt order unreliable']]});
        continue;
      }
      const last = g.events.at(-1), first = g.events[0];
      result.push({key:'b' + g.sid, kind:'alert', time:time(last[0]), level, title:g.title.replace(/^SID \d+ · /, '') + ' ×' + g.events.length,
        who:'Background monitor', source:'Boot Suricata', group:g, words:WORDS[g.sid === 2001219 ? 'ssh' : 'boot'],
        facts:[['Signature', g.sid], ['Kept alerts', g.events.length + ' of 20 max'], ['First kept', stampText(first[0] * 1000)], ['Latest', stampText(last[0] * 1000)],
          ['Average gap', g.events.length > 1 ? Math.round((last[0] - first[0]) / (g.events.length - 1)) + ' s between records' : 'One record'], ...(g.listener ? [['Port 22 now', g.listener.replace('TCP 22 · ', '')]] : [])]});
    }
    (state.protection?.rows || []).forEach((r, i) => {
      if (used.has(i)) return;
      const kind = r[1] === 'Alert' ? 'packet' : r[1] === 'Blocked' ? 'block' : r[1] === 'Rule applied' ? 'rule' : '';
      if (kind) result.push({key:kind + r.join('|') + (kind === 'block' ? i : ''), kind:'alert', time:r[0], level:kind === 'packet' ? 'MEDIUM' : 'LOW',
        title:kind === 'block' ? 'Defender blocked a connection' : kind === 'rule' ? 'Temporary firewall rule added' : r[3], who:kind === 'packet' ? r[4] + ' → ' + r[5] : r[2], source:r[2], words:WORDS[kind],
        address:kind === 'packet' ? r[5] : kind === 'rule' ? r[5].slice(0, r[5].lastIndexOf(':')) : '',
        facts:[['Time', r[0]], ['Action', r[1]], ['Policy or signature', r[3]], ['Source IP', r[4]], ['Destination', r[5]]]});
    });
    for (const t of state.guardian?.traps.touched || []) result.push({key:'t' + t.file + t.rule, kind:'alert', time:time(t.at), level:t.level, title:t.title, who:t.file, source:'Decoy files', words:WORDS[t.rule],
      facts:[['File', t.file], ['Folder', state.guardian.traps.folder], ['Noticed', stampText(t.at * 1000)]]});
    const left = state.leftovers;
    for (const x of left?.items || []) result.push({key:'l' + [x.check, x.where, x.name].join('|'), kind:'alert', time:time(left.at), level:x.level, title:x.title, who:x.name, source:'Leftovers check', words:WORDS['leftover_' + x.check],
      facts:[['Found in', x.where], ['Name', x.name], ['Path', x.path || 'Not in a temporary folder'], ['Checked', stampText(left.at * 1000)]]});
    const logs = state.theft_logs;
    for (const at of logs?.refusals || []) result.push({key:'x' + at, kind:'alert', time:sameDay(at) ? time(at) : stampText(at * 1000), at, level:'MEDIUM', title:'Chrome refused to hand over its key', who:'Chrome', source:'Application log', words:WORDS.theft_chrome,
      facts:[['Time', stampText(at * 1000)], ['Event', '257 from Chrome']]});
    for (const x of logs?.short || []) result.push({key:'y' + x.at + x.name, kind:'alert', time:sameDay(x.at) ? time(x.at) : stampText(x.at * 1000), at:x.at, level:'MEDIUM', title:'Scheduled task deleted after ' + plural(x.seconds, 'second'), who:x.name, source:'Security log', words:WORDS.theft_task,
      facts:[['Task', x.name], ['Starts', x.program || 'Not stated'], ['Deleted', stampText(x.at * 1000)], ['Events', '4698 and 4699']]});
    for (const r of state.review || []) result.push({key:'r' + r.join('|'), kind:'change', time:r[0], level:r[1], title:r[2], who:r[3], app:r[3], source:'This session',
      words:WORDS[r[2]] || ['Something changed in the list of listening apps.', 'Check that you know the app.', 'A change is not proof of a problem.'], facts:[['Application', r[3]], ['Endpoint', r[4]], ['Time', r[0]], ['Observation', r[2]]]});
    return order(result);
  }
  const worth = list => list.filter(f => (RANK[f.level] ?? 5) < 4);

  // ---- Rooms --------------------------------------------------------------
  const nav = document.querySelector('.section-nav');
  const tabs = new Map(ROOMS.map(([id, name]) => [id, h('button', {
    type:'button', role:'tab', id:'tab-' + id, 'aria-controls':'room-' + id, on:() => { location.hash = id; }
  }, name)]));
  nav.append(...tabs.values());
  nav.addEventListener('keydown', event => {
    const step = {ArrowRight:1, ArrowLeft:-1}[event.key];
    if (!step) return;
    const next = (ROOMS.findIndex(r => r[0] === room) + step + ROOMS.length) % ROOMS.length;
    location.hash = ROOMS[next][0]; tabs.get(ROOMS[next][0]).focus();
  });
  tabs.get('help').setAttribute('aria-keyshortcuts', 'F1');
  tabs.get('help').title = 'Help (F1)';
  // Links inside the shared globe panel use the Linux page's names.
  const ALIASES = {'live-connection-table':'evidence/connections', 'ops-lens-title':'evidence/connections', 'operations-title':'sensors', 'live-globe-title':'setup', 'room-reports-title':'reports'};
  const INTEL = {map:'World map', news:'Security news', sites:'Websites', lookup:'Look up'};
  let intel = 'map';
  function go() {
    let [target, sub] = decodeURIComponent(location.hash.slice(1)).split('/');
    if (target === 'w-rooms') { el('w-rooms').focus(); return; }
    if (ALIASES[target]) {
      const picked = document.querySelector('.hz-row[aria-pressed=true],.hz-city[aria-pressed=true]');
      const label = (picked?.dataset.key || picked?.dataset.place || '').split('|').slice(2).join('|');
      if (target === 'live-connection-table') { el('w-ev-search').value = label; evidence.query = label.toLowerCase(); }
      [target, sub] = ALIASES[target].split('/');
    }
    room = ROOMS.some(r => r[0] === target) ? target : 'hud';
    if (room === 'intel' && INTEL[sub]) intel = sub;
    if (room === 'evidence' && sub && evidence.tabs()[sub]) { evidence.tab = sub; evidence.sort = null; }
    for (const [id] of ROOMS) {
      el('room-' + id).hidden = id !== room;
      tabs.get(id).setAttribute('aria-selected', String(id === room));
      tabs.get(id).tabIndex = id === room ? 0 : -1;
    }
    el('w-rooms').scrollTop = 0;
    globe?.setAway(room !== 'hud');
    draw();
  }
  addEventListener('hashchange', go);

  // ---- Globe --------------------------------------------------------------
  const mask = Uint8Array.from(atob(LAND_MASK), c => c.charCodeAt(0));
  const globe = createHorizon(el('horizon'), async () => {
    const reply = await fetch('/earth.jpg');
    return reply.ok ? reply.blob() : null;
  }, mask);
  const hz = name => document.querySelector('#horizon [data-hz="' + name + '"]');
  let view = 'world', settled = false, wasReady = false;
  hz('world').addEventListener('click', () => { view = 'world'; settled = true; feed(); });
  hz('links').addEventListener('click', () => { view = 'links'; settled = true; feed(); });
  const placeBox = h('div', {class:'w-place', hidden:true});
  document.querySelector('.hz-stage').append(placeBox);
  document.querySelector('.hz-daily').childNodes[1].textContent = 'Make a report';

  function feed() {
    if (!state || !globe) return;
    const map = state.map || {}, ready = map.status === 'ready' && map.anchor;
    if (ready && !wasReady && view !== 'world') { wasReady = true; hz('world').click(); return; }
    wasReady = Boolean(ready);
    if (!settled) { settled = true; if (!ready) { hz('links').click(); return; } }
    const demo = !live(), waiting = !demo && !state.rows;
    const need = view === 'world' && (demo || !ready);
    placeBox.hidden = !need;
    if (need) drawPlaceBox(map, demo);
    if (waiting) {
      globe.clearMap();
      document.querySelector('[data-hv=empty]').textContent = state.error ? 'Readings stopped' : 'Reading this PC';
      document.querySelector('[data-hv=reason]').textContent = state.error || 'The first reading takes a few seconds.';
    }
    else {
      const when = new Date((state.at || state.started) * 1000).toISOString(), side = {packets:0, bytes:0, last_seen:when};
      const list = demo ? state.demo.events.filter(e => e[1] === 'TCP' || e[1] === 'UDP').map(e => ({app:e[3], port:0, type:e[1], host:e[3], peer_port:Number(e[3].split(':').at(-1))})) : outside();
      const apps = tally(list, r => r.app), index = new Map(apps.map(([name], i) => [name, i]));
      const peers = (key, value) => new Set(list.filter(r => key(r) === value).map(r => r.host)).size;
      const hosts = new Set(list.map(r => r.host)).size;
      const links = view === 'links', anchor = links ? {latitude:0, longitude:0, label:demo ? 'Sample PC' : 'This PC', country:''} : demo ? null : map.anchor;
      const place = r => links ? {latitude:Math.floor(index.get(r.app) / 100), longitude:index.get(r.app) % 100, label:r.app, country:''} : r.place || null;
      const connections = list.map(r => ({protocol:r.type.slice(0, 3), service_hint:null, active:true, state:'recent',
        a:{ip:'', port:r.port, local:true, location:anchor}, b:{ip:r.host, port:r.peer_port, local:false, location:place(r)}, a_to_b:side, b_to_a:side}));
      const info = 'Each line is an open connection. Moving dots mark it as open. They do not show measured traffic or who started it.';
      const words = links ? {home:demo ? 'Sample PC' : 'This PC', homeText:'Lines run from this PC to each app’s open connections. ' + info, list:demo ? 'Top destinations' : 'Top apps', none:'No open connections right now.',
        place:g => demo ? plural(g.count, 'synthetic event') + ' to ' + g.name + '.' : g.name + ' has ' + plural(g.count, 'open connection') + ' to ' + plural(peers(r => r.app, g.label), 'address', 'addresses') + '.',
        mapped:plural(apps.length, demo ? 'destination' : 'app'), unmapped:plural(hosts, 'address', 'addresses'), origin:'',
        missingTitle:'Unassigned connections', missing:'Windows did not name an app for these connections.', info,
        overviewTitle:plural(list.length, demo ? 'synthetic event' : 'open connection'), overview:demo ? 'These come from the built-in sample.' : 'Grouped by the app that owns them. Connections inside this PC are left out.', note:''}
        : {home:'Your exit', homeText:(map.anchor?.label || 'This area') + ' is the approximate place where your traffic joins the internet. With a VPN, it is the VPN’s place.', list:'Top locations', none:'No open connection has a known place.',
          place:g => plural(g.count, 'open connection') + ' to this area, from ' + tally(list.filter(r => r.place?.label === g.label), r => r.app).slice(0, 3).map(a => a[0]).join(', ') + '.',
          mapped:plural(list.filter(r => r.place).length, 'connection') + ' placed', unmapped:plural(list.filter(r => !r.place).length, 'connection') + ' not placed', origin:map.anchor ? 'Exit near ' + map.anchor.label : '',
          missingTitle:'Connections with no place', missing:'Home-network addresses have no place on a world map, and some internet addresses are missing from the free list. Links shows them all.',
          info:'Places come from the free DB-IP list, looked up on this PC. They are approximate and can be the wrong city. ' + info,
          overviewTitle:plural(list.length, 'open connection'), overview:'Grouped by approximate place.', note:'Locations by DB-IP.com · approximate · lines are illustrative'};
      words.status = demo ? 'Synthetic sample' : (state.paused ? 'Paused at ' : 'Read at ') + time(state.at);
      globe.showMap({connections, geography:{anchor}, capture:{state:state.paused ? 'stopped' : 'running'}, totals:{truncated:false}, generated_at:when, words},
        !need, () => state.paused ? [] : ['a_to_b', 'b_to_a']);
    }
    document.querySelector('[data-hz=info] span').textContent = view === 'links' ? 'About these lines' : 'Approximate locations';
    if (need) {
      document.querySelector('.hz-nodata').hidden = true;
      const say = (name, text) => { document.querySelector('[data-hv=' + name + ']').textContent = text; };
      say('status', demo ? 'Synthetic sample' : 'Map locations are ' + (map.status === 'working' ? 'loading' : 'off'));
      say('mapped', 'Links works without a map'); say('unmapped', ''); say('origin', ''); say('note', '');
    }
    globe.guide(advice(), null, 'Recent');
  }
  function drawPlaceBox(map, demo) {
    const key = JSON.stringify([map.status, map.message, demo]);
    if (placeBox.dataset.shown === key) return;
    placeBox.dataset.shown = key;
    if (demo) placeBox.replaceChildren(h('strong', {}, 'No map for sample data'), h('p', {}, 'The sample uses made-up addresses. Choose Links, or switch to Live.'));
    else if (map.status === 'working') placeBox.replaceChildren(h('strong', {}, 'Preparing the globe'), h('p', {}, map.message));
    else placeBox.replaceChildren(h('strong', {}, map.status === 'ready' ? 'Your exit has no known place' : 'Put connections on the globe'),
      h('p', {}, map.message || 'Downloads a free location file from DB-IP (about 60 MB) and asks api64.ipify.org for your public address. The addresses your apps use are looked up on this PC and are not sent anywhere.'),
      button(map.status === 'off' ? 'Turn on map locations' : 'Try again', 'map-on', undefined, true));
  }
  function advice() {
    const p = state.protection || {}, list = worth(findings());
    const say = (title, message, action, target, proof, unknown) => ({title, message, action, target, answers:{why:message, proof, unknown}});
    if (!live()) return say('This is sample data', 'Look around safely. Switch to Live when you want to see this PC.', 'See sample findings', '#findings', plural(state.demo.events.length, 'made-up event') + ' and ' + plural(state.demo.findings.length, 'finding') + ' from the built-in sample.', 'Nothing here describes your PC.');
    if (state.update.reopen) return say('A new version is ready', 'It is installed. Setup has a button that opens it and closes this one.', 'Open Setup', '#setup', 'The updater changed the Start menu shortcut.', 'Whether you want to finish something here first.');
    if (state.error) return say('Readings stopped', state.error, 'Check sensors', '#sensors', 'The last reading failed.', 'What happened since then.');
    if (state.paused) return say('Readings are paused', 'Press Resume to carry on. The background monitor keeps running on its own.', 'Check sensors', '#sensors', 'You paused this window.', 'Connections opened while paused.');
    if (!state.rows) return say('Reading this PC', 'The first reading takes a few seconds.', 'Check sensors', '#sensors', 'Nothing has arrived yet.', 'Everything, until the first reading.');
    const strong = list.filter(f => RANK[f.level] < 2);
    if (strong.length) return say(strong[0].title, strong[0].words[0] + ' ' + strong[0].words[1], 'Review it', '#findings', plural(strong.length, 'high-priority item') + '. Source: ' + strong[0].source + '.', strong[0].words[2]);
    if (Object.values(state.firewall || {}).includes(false)) return say('Windows Firewall is off for a network type', 'Turn it back on unless another firewall protects this PC.', 'Check sensors', '#sensors', 'Off: ' + Object.entries(state.firewall).filter(e => e[1] === false).map(e => e[0]).join(', ') + '.', 'Whether another product or a policy manages it.');
    if (!state.setup) return say('Background protection isn’t set up', 'You can see connections now. Protection adds traffic rules, Defender blocking and monitoring from startup.', 'See how', '#setup', 'The protected monitor folder was not found.', 'What happened before you opened this window.');
    if (p.boot && !p.boot.fresh || !p.boot) return say('The background monitor isn’t reporting', 'Sensors has a button that starts it again.', 'Open Sensors', '#sensors', p.boot ? 'Its last report was at ' + time(p.boot.at) + '.' : 'No report was found.', 'Traffic since that report.');
    if (p.rules?.published && days(p.rules.published) > 7) return say('Traffic rules are over a week old', 'Automatic blocking pauses when rules are stale. Update them now.', 'Update rules', '#sensors', 'Published ' + stampText(p.rules.published) + '.', 'Newer known threats.');
    if (state.update.offer) return say('A new version is available', 'You have ' + state.build + '. The newest is ' + state.update.offer + '.', 'Update', '#setup', 'GitHub reported a different version when MEGALODON opened.', 'What changed. You approve the update first.');
    if (state.gaps?.length) return say('Some readings are missing', 'Windows did not return: ' + state.gaps.join(', ') + '. This often clears by itself.', 'Check sensors', '#sensors', 'Missing: ' + state.gaps.join(', ') + '.', 'Connections in the missing lists.');
    if (list.length) return say(plural(list.length, 'item') + ' worth a look', 'Newest: ' + list[0].title + '. ' + list[0].words[0], 'Review findings', '#findings', list.slice(0, 3).map(f => f.title).join('; ') + '.', 'These are reasons to look, not proof of an attack.');
    return say('Nothing is asking for a decision', 'The checks that are running have not flagged anything. They cannot prove this PC is clean.', 'See what is watching', '#sensors', 'The background monitor reported at ' + time(p.boot.at) + '.', 'Encrypted content, very short connections, and anything no rule describes.');
  }

  // ---- Speed chart --------------------------------------------------------
  let hover = null;
  const chart = el('w-chart');
  function series() {
    if (!state) return [];
    if (!live()) return (state.demo?.series || []).map(v => [v, null]);
    return Array(Math.max(0, 60 - (state.rates || []).length)).fill([null, null]).concat(state.rates || []);
  }
  function drawChart() {
    const data = series(), w = chart.clientWidth, hh = chart.clientHeight;
    const some = data.some(r => r[0] !== null || r[1] !== null);
    el('w-chart-empty').hidden = some;
    if (!w || !hh) return;
    const ratio = Math.min(2, devicePixelRatio || 1);
    chart.width = Math.round(w * ratio); chart.height = Math.round(hh * ratio);
    const c = chart.getContext('2d');
    c.scale(ratio, ratio);
    if (!some) return;
    const top = Math.max(1024, ...data.flat().filter(v => v !== null)), base = hh - 4;
    const x = i => 62 + i * (w - 70) / Math.max(1, data.length - 1), y = v => base - v / top * (base - 12);
    c.font = '12px "Segoe UI", sans-serif'; c.textBaseline = 'middle';
    for (let i = 0; i < 3; i++) {
      const at = y(top * i / 2);
      c.strokeStyle = '#6685ae30'; c.beginPath(); c.moveTo(62, at); c.lineTo(w, at); c.stroke();
      c.fillStyle = '#9fb3c8'; c.fillText(size(top * i / 2), 0, Math.min(base - 6, Math.max(8, at)));
    }
    [[1, '#ae9aff'], [0, live() ? '#67efdd' : '#ffd08c']].forEach(([lane, color]) => {
      let start = null;
      const finish = end => {
        if (start === null) return;
        const fill = c.createLinearGradient(0, 0, 0, base);
        fill.addColorStop(0, color + '55'); fill.addColorStop(1, color + '03');
        c.beginPath();
        for (let i = start; i <= end; i++) c[i === start ? 'moveTo' : 'lineTo'](x(i), y(data[i][lane]));
        c.strokeStyle = color; c.lineWidth = 2; c.lineJoin = 'round'; c.stroke();
        c.lineTo(x(end), base); c.lineTo(x(start), base); c.fillStyle = fill; c.fill();
        c.beginPath(); c.arc(x(end), y(data[end][lane]), 3.4, 0, 7); c.fillStyle = color; c.fill();
        start = null;
      };
      data.forEach((r, i) => { if (r[lane] === null) finish(i - 1); else if (start === null) start = i; });
      finish(data.length - 1);
    });
    const i = hover === null ? null : Math.round((hover - 62) / ((w - 70) / Math.max(1, data.length - 1)));
    const picked = i !== null && data[i];
    if (picked) { c.strokeStyle = '#d2edff90'; c.lineWidth = 1; c.beginPath(); c.moveTo(x(i), 0); c.lineTo(x(i), base); c.stroke(); }
    el('w-axis-read').textContent = !picked ? '' : live() ? (picked[0] === null ? 'No reading' : '↓ ' + size(picked[0], '/s') + '   ↑ ' + size(picked[1], '/s')) + ' · ' + (data.length - 1 - i) * state.interval + ' s ago' : size(picked[0]) + ' at second ' + i;
  }
  chart.addEventListener('pointermove', e => { hover = e.offsetX; drawChart(); });
  chart.addEventListener('pointerleave', () => { hover = null; drawChart(); });
  if (typeof ResizeObserver === 'function') new ResizeObserver(drawChart).observe(chart);

  // ---- HUD ----------------------------------------------------------------
  function drawProcessUsage() {
    const profile = el('w-profile');
    profile.hidden = !live();
    if (!live() || !profile.open) return;
    const processes = state.processes || {};
    part('w-processes', lost ? 'lost' : state.error ? 'error' : state.paused ? 'paused' : [processes, state.inspect?.active], () => {
      if (lost) return h('p', {}, 'Disconnected. Current process readings unavailable.');
      if (state.error) return h('p', {}, 'Readings failed. Current process readings unavailable.');
      if (state.paused) return h('p', {}, 'Readings paused');
      return [['desktop', 'Desktop'], ['inspection', 'Desktop inspection']].map(([key, label]) => {
        const row = processes[key];
        const title = h('strong', {}, label);
        if (key === 'inspection' && !state.inspect?.active) return h('div', {}, title, 'Off in desktop. Check Sensors for boot monitoring.');
        if (!row) return h('div', {}, title, 'Waiting for a process reading');
        const measured = Number.isFinite(row.cpu) && row.cpu >= 0 && row.cpu <= 100;
        return h('div', {}, title,
          h('b', {}, measured ? row.cpu + '% CPU' : 'CPU unavailable'),
          measured ? h('meter', {min:0, max:100, value:row.cpu, 'aria-label':label + ' CPU percent'}) : null,
          h('span', {}, 'Logical cores ' + (row.cores ?? '—')),
          h('span', {}, 'Resident ' + size(row.resident)),
          h('span', {}, 'Private commit ' + size(row.private)));
      });
    });
  }
  el('w-profile').addEventListener('toggle', () => { if (state) drawProcessUsage(); });
  function drawHud() {
    const list = findings(), look = worth(list), p = state.protection || {}, n = state.counts || {};
    const guard = !live() ? 'Sample' : lost || state.error || state.paused ? 'Unknown' : !state.setup ? 'Not set up' : p.boot?.fresh ? 'Fresh' : 'Not reporting';
    const band = live() ? [[count(look.length), 'Worth a look', '#findings'], [count(n.established), 'Connections', '#evidence/connections'], [count(n.listening), 'Listeners', '#evidence/listeners'], [guard, 'Boot heartbeat', '#sensors']]
      : [[count(list.length), 'Sample findings', '#findings'], [count(state.demo.events.length), 'Sample events', '#evidence/events']];
    part('w-band', band, () => band.map(b => h('a', {href:b[2], 'data-key':b[2]}, h('strong', {}, b[0]), h('span', {}, b[1]), h('b', {'aria-hidden':'true'}, '↗'))));
    const last = (state.rates || []).at(-1) || [null, null];
    el('w-pulse-title').textContent = live() ? 'Network speed' : 'Sample traffic by second';
    el('w-rx').textContent = live() ? size(last[0], '/s') : size(series().reduce((a, r) => a + r[0], 0));
    el('w-tx').parentNode.hidden = el('w-adapter').parentNode.hidden = !live();
    document.querySelector('.w-rx').textContent = live() ? 'Receive' : 'Total';
    el('w-tx').textContent = live() ? size(last[1], '/s') : '—';
    el('w-axis-from').textContent = live() ? '2 minutes ago' : 'Start'; el('w-axis-to').textContent = live() ? 'Now' : 'End';
    const adapters = state.adapters || [];
    part('w-adapter', [adapters, state.chosen], () => adapters.length ? adapters.map(a => h('option', {value:a.id, selected:a.id === state.chosen}, a.name)) : h('option', {}, live() ? 'No active adapter' : 'Sample'));
    el('w-adapter').disabled = !adapters.length || state.paused || state.inspect?.active;
    drawChart();
    const use = state.usage || {}, fw = Object.entries(state.firewall || {}), off = fw.filter(e => e[1] === false), known = fw.length && fw.every(e => e[1] !== null);
    drawProcessUsage();
    const share = use.memory_total ? 100 * use.memory_used / use.memory_total : null;
    const inside = rows('connections').filter(r => r.state === 'Established' && r.scope === 'Loopback').length;
    const tiles = live() ? [['Established TCP', count(n.established), inside ? plural(inside, 'of them is', 'of them are') + ' inside this PC' : 'Open connections right now', '#evidence/connections'], ['Listening TCP', count(n.listening), 'Apps waiting for a connection', '#evidence/listeners'],
      ['Bound UDP', count(n.udp), 'Local UDP sockets', '#evidence/udp'], ['Processor', use.cpu === null || use.cpu === undefined ? '—' : use.cpu + '%', 'Whole PC', '', use.cpu], ['Memory', share === null ? '—' : Math.round(share) + '%', share === null ? 'Whole PC' : size(use.memory_used) + ' of ' + size(use.memory_total), '', share],
      ['Windows Firewall', !fw.length ? '—' : off.length ? 'Check' : known ? 'On' : 'Unknown', off.length ? 'Off for ' + off.map(e => e[0]).join(', ') : known ? 'All network types' : 'Could not read every setting', '#sensors']]
      : [['Sample events', count(state.demo.events.length), 'Made-up packet records', '#evidence/events'], ['Findings', count(list.length), 'From the real detectors', '#findings'], ['High or critical', count(list.filter(f => RANK[f.level] < 2).length), 'Highest priority first', '#findings'], ['Sample size', size(series().reduce((a, r) => a + r[0], 0)), 'Total bytes', '']];
    part('w-tiles', tiles, () => tiles.map(t => h(t[3] ? 'a' : 'div', {class:'w-tile', href:t[3] || null, 'data-key':t[0]}, h('span', {}, t[0]), h('b', {}, t[1]), typeof t[4] === 'number' && h('div', {class:'w-meter'}, h('i', {width:Math.min(100, t[4]) + '%'})), h('small', {}, t[2]))));
    const apps = live() ? tally(outside(), r => r.app).slice(0, 7) : tally(state.demo.events, e => e[3]).slice(0, 7);
    el('w-top-title').textContent = live() ? 'Apps online now' : 'Sample destinations';
    part('w-top', apps, () => apps.length ? apps.map(([name, value]) => h('button', {type:'button', class:'w-row w-app-row', 'data-key':name, title:'Show connections for ' + name, on:() => show(live() ? 'connections' : 'events', name)},
      h('span', {}, name), h('em', {}, h('i', {width:100 * value / apps[0][1] + '%'})), h('b', {}, count(value)))) : h('p', {class:'w-empty'}, 'No open connections outside this PC.'));
    const latest = list.slice(0, 6);
    part('w-latest', latest.map(f => [f.key, f.level, f.title, f.who, f.time]), () => latest.length ? latest.map(f => h('button', {type:'button', class:'w-row w-find-row', 'data-key':f.key, on:() => { finding = f.key; location.hash = 'findings'; }},
      chip(NAME[f.level] || f.level, TONE[f.level]), h('span', {}, f.title + ' · ' + f.who), h('small', {}, f.time))) : h('p', {class:'w-empty'}, 'Nothing has been flagged in this session.'));
  }
  el('w-adapter').addEventListener('change', event => act('adapter', event.target.value));

  // ---- Findings -----------------------------------------------------------
  let finding = '';
  for (const id of ['w-find-search', 'w-find-filter']) el(id).addEventListener('input', () => drawFindings());
  function drawFindings() {
    const all = findings(), query = el('w-find-search').value.trim().toLowerCase(), filter = el('w-find-filter').value;
    const list = all.filter(f => (filter === 'all' || filter === 'review' && RANK[f.level] < 4 || filter === f.kind) && (!query || JSON.stringify([f.title, f.who, f.source, f.facts]).toLowerCase().includes(query)));
    if (!list.some(f => f.key === finding)) finding = list[0]?.key || '';
    el('w-feed-count').textContent = list.length + ' of ' + all.length;
    part('w-feed-list', [list.map(f => [f.key, f.time, f.title, f.level]), finding], () => list.length ? list.map(f => h('button', {type:'button', class:'w-item', 'data-key':f.key, 'aria-pressed':String(f.key === finding), on:() => { finding = f.key; drawFindings(); }},
      h('span', {}, f.source, chip(NAME[f.level] || f.level, TONE[f.level])), h('strong', {}, f.title), h('span', {}, f.who, h('span', {}, f.time)))) : h('p', {class:'w-empty'}, all.length ? 'Nothing matches.' : 'Nothing flagged yet. This fills up as apps start and rules match.'));
    const f = list.find(item => item.key === finding);
    part('w-pick', f || null, () => {
      if (!f) return h('p', {class:'w-empty'}, 'Choose an item to see its facts.');
      if (f.ssh) {
        const panel = sshPanel(f);
        el('w-pick').dataset.review = f.key;
        return panel;
      }
      const parts = [chip(NAME[f.level] || f.level, TONE[f.level]), h('h2', {}, f.title), h('p', {}, f.source + ' · ' + f.time), facts(f.facts)];
      if (f.group) {
        const max = Math.max(...f.group.bins);
        parts.push(h('h3', {}, 'When it happened'), h('div', {class:'w-bins', role:'img', 'aria-label':'Counts from oldest to newest: ' + f.group.bins.join(', ')}, f.group.bins.map(b => h('div', {}, String(b), h('i', {height:92 * b / max + 'px'})))),
          h('p', {class:'w-hint'}, f.group.bins.length > 1 ? 'Ten equal slices, oldest on the left. Kept alerts only.' : 'All within one second.'),
          h('div', {class:'w-log', tabindex:'0', role:'region', 'aria-label':'Alert times'}, [...f.group.events].reverse().map(e => moment(new Date(e[0] * 1000)) + '   severity ' + e[1]).join('\n')));
      }
      return parts;
    });
    part('w-plain', f ? [f.key, f.words] : null, () => f ? [chip('Rules-based · no AI', ''), h('h2', {}, 'In plain words'), h('p', {}, f.words[0]), h('h3', {}, 'First step'), h('p', {}, f.words[1]), h('h3', {}, 'What this can’t tell you'), h('p', {}, f.words[2]),
      h('div', {class:'w-actions'}, f.app && h('button', {type:'button', class:'w-btn', on:() => show(f.title.includes('istener') || f.title.includes('bind') ? 'listeners' : 'connections', f.app)}, 'Show this app'),
        (f.ssh || f.group?.sid === 2001219) && h('button', {type:'button', class:'w-btn', on:() => show('listeners', ':22')}, 'Check port 22'), f.address && h('button', {type:'button', class:'w-btn', on:() => lookup(f.address)}, 'Look up address'),
        f.source === 'Defender' && button('Open Windows Security', 'open', 'security'))] : h('p', {class:'w-empty'}, 'An explanation appears here.'));
  }
  const facts = list => h('dl', {class:'w-facts'}, list.flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v)]));

  // ---- Sensors ------------------------------------------------------------
  const card = (title, status, tone, big, list, text, ...actions) => h('section', {class:'w-card'}, h('header', {}, h('h3', {}, title), chip(status, tone)), big ? h('p', {class:'w-big'}, big) : null,
    list?.length ? facts(list) : null, text && h('p', {}, text), actions.some(Boolean) && h('div', {class:'w-actions'}, actions));
  function drawSensors() {
    const p = state.protection || {}, i = state.inspect || {}, u = state.update, boot = p.boot, rules = p.rules, def = p.defender, fw = Object.entries(state.firewall || {});
    const demo = !live(), stale = rules?.published && days(rules.published) > 7, n = state.counts || {}, st = state.startup || {};
    if (!demo && (lost || state.error || state.paused)) {
      part('w-sensors', ['unavailable', lost, Boolean(state.error)], () => card('Sensor status', 'Unknown', 'warn',
        lost ? 'Connection interrupted' : state.error ? 'Desktop reading failed' : 'Desktop readings paused', [],
        'Current coverage and action status are unavailable. Check again after the desktop resumes reporting.'));
      return;
    }
    const key = [demo, lost, p.receipt_issue, state.paused, state.setup, boot && {...boot, at:Math.floor(boot.at / 15)}, rules, def, p.defender_text, i, u, fw, n, state.gaps, state.build, st];
    part('w-sensors', key, () => demo ? card('Demo', 'Sample data', 'warn', 'No sensor is read in Demo', [], 'Switch to Live to read this PC. Protection that runs in the background is not affected.', button('Switch to Live', 'live', undefined, true)) : [
      card('Windows connections', state.paused ? 'Paused' : !state.rows ? 'Starting' : state.gaps?.length ? 'Partly read' : 'Reading', state.paused || state.gaps?.length ? 'warn' : 'good', plural(n.established, 'open connection'),
        [['Listening TCP', count(n.listening)], ['Bound UDP', count(n.udp)], ['Missing', state.gaps?.length ? state.gaps.join(', ') : 'Nothing']], 'Read from Windows every two seconds. No packets are captured for this.', link('See the list', '#evidence/connections')),
      card('Observation coverage', demo || state.paused || lost || p.receipt_issue || i.ssh?.some(g => g.clock) ? 'Check evidence' : 'Host only', 'warn', '',
        [['Desktop', i.active ? 'Selected adapter' : 'Inspection off'], ['Boot receipts', p.receipt_issue ? 'Invalid or unordered' : boot?.fresh && !state.paused && !lost ? 'Recent status' : 'Unknown'],
         ['Household traffic', 'Unverified']], 'Traffic between other devices may bypass this PC. Encrypted content and remote applications are outside this view. Matching rules can overlap across sensors.'),
      card('Background monitor', !state.setup ? 'Not set up' : boot?.fresh ? 'Reporting' : 'Not reporting', boot?.fresh ? 'good' : 'warn', boot?.fresh ? boot.state : boot ? 'Last report at ' + time(boot.at) : 'No report',
        boot?.fresh ? [['Packets checked', count(boot.packets)], ['Capture drops', count(boot.dropped)],
          ['Alerts', count(boot.alerts)], ['Temporary rules added', count(boot.blocks)], ['Last report', ago(boot.at)]] : [],
        !boot?.fresh && st.message || 'Boot totals cover all rules. An alert alone does not trigger containment. A rule addition does not prove a packet was blocked.', !state.setup && link('Set it up', '#setup'),
        state.setup && !boot?.fresh && h('button', {type:'button', class:'w-btn w-main', disabled:st.starting, 'data-key':'start-protection', on:() => act('start-protection')}, st.starting ? 'Starting…' : 'Start protection')),
      card('Traffic rules', u.running ? 'Updating' : !rules ? 'None found' : stale ? 'Old' : 'Current', !rules || stale ? 'warn' : 'good', rules ? plural(rules.rules, 'rule') : 'No rules yet',
        rules ? [['Known bad addresses', count(rules.indicators)], ['Published', rules.published ? stampText(rules.published) : 'Unknown'], ['Last attempt', stampText(rules.attempt)], ['Result', rules.result]] : [], u.message || 'Emerging Threats Open. Updates run each day at 3:00 and when you ask.',
        h('button', {type:'button', class:'w-btn w-main', disabled:u.running, 'data-key':'update', on:() => act('update')}, u.running ? 'Updating…' : 'Update now')),
      card('Automatic blocking', !boot?.fresh ? 'Unknown' : boot.active ? plural(boot.active, 'rule') + ' active' : 'Standing by', boot?.fresh ? 'good' : '', boot?.fresh ? plural(boot.active, 'temporary rule') : 'No report',
        boot?.fresh ? [['Policy', boot.policy]] : [], 'Blocks one outbound address for ten minutes, only for an exact match with a known control server. Eight rules at most.', button('Open Windows Firewall', 'open', 'firewall')),
      card('Microsoft Defender', def ? def.mode : 'Not confirmed', def?.mode === 'Block' ? 'good' : 'warn', def ? def.readable ? plural(def.blocked, 'block') + ' in 24 hours' : 'Block history not readable' : p.defender_text || 'Checking',
        [['Network Protection', def ? def.mode : 'Unknown'], ['Event history', def ? def.readable ? 'Readable' : 'Not readable' : 'Unknown']], 'Stops connections to addresses with a bad reputation, for every app on this PC.', button('Open Windows Security', 'open', 'security')),
      card('Windows Firewall', !fw.length ? 'Unknown' : fw.some(e => e[1] === false) ? 'Partly off' : fw.every(e => e[1]) ? 'On' : 'Unknown', fw.length && fw.every(e => e[1]) ? 'good' : 'warn', '', fw.map(e => [e[0] + ' networks', e[1] === null ? 'Unknown' : e[1] ? 'On' : 'Off']), 'This PC’s own setting. A company policy can override it.', button('Open Windows Firewall', 'open', 'firewall')),
      card('Packet inspection', i.active ? 'Inspecting' : 'Off', i.active ? 'good' : '', i.active ? plural(i.alerts, 'alert') : '', i.active ? [['Packets', count(i.packets)], ['Dropped', count(i.drops)]] : [], i.active || i.status !== 'Inspection off' ? i.status : 'A closer look at one adapter while you watch. It stops when this window closes, and nothing is recorded.',
        i.active ? button('Stop inspection', 'stop-inspect') : h('button', {type:'button', class:'w-btn', disabled:state.paused || !state.rows, 'data-key':'inspect', on:() => act('inspect')}, 'Inspect packets')),
    ]);
    const log = p.rows || [];
    el('w-log-count').textContent = plural(log.length, 'row');
    part('w-log', log, () => log.length ? log.map(r => h('tr', {}, r.map(v => h('td', {class:v === '—' ? 'w-quiet' : null}, v)))) : h('tr', {}, h('td', {colspan:'6'}, demo ? 'Switch to Live to read the log.' : 'Nothing recorded yet.')));
  }

  // ---- Leftovers check ----------------------------------------------------
  function leftoversCard() {
    const l = state.leftovers, off = !l?.on;
    const SAID = {found:'Found', 'not seen':'Not seen', unknown:'Unknown', absent:'Discord is not here'};
    const say = id => l.failed ? 'Unknown' : SAID[l.results[id]] || 'Not checked yet';
    const gaps = l?.unread || [], found = l?.items?.length || 0;
    return card('Password stealer leftovers', !live() ? 'Live only' : off ? 'Off' : found ? plural(found, 'thing') + ' to look at' : l.failed || gaps.length ? 'Partly unknown' : l.at ? 'Nothing seen' : 'Waiting', off ? '' : found ? 'bad' : l.failed || gaps.length ? 'warn' : '', '',
      off ? [] : [['Entry named WindowsSystemService', say('name')], ['Startup from a temporary folder', say('temporary')], ['App folder inside Discord', say('discord')],
        ...(l.at ? [['Checked', time(l.at)]] : []), ...(gaps.length ? [['Could not read', gaps.slice(0, 6).join(', ') + (gaps.length > 6 ? ' and ' + (gaps.length - 6) + ' more' : '')]] : [])],
      off ? 'Looks for three things one password stealer leaves behind: a startup entry, a startup program in a temporary folder and a changed Discord. Reads only, every ten minutes while MEGALODON is open. It removes nothing.'
        : 'Not seen does not prove this PC is clean. Scheduled tasks and services are not checked, and a stealer can take passwords without leaving anything. Nothing is removed.',
      ...(off ? [h('button', {type:'button', class:'w-btn', disabled:!live() || state.paused || !state.rows, 'data-key':'leftovers-on', on:() => act('leftovers-on')}, 'Turn on')]
        : [h('button', {type:'button', class:'w-btn', disabled:state.paused, 'data-key':'leftovers-check', on:() => act('leftovers-check')}, 'Check now'), button('Turn off', 'leftovers-off'), found > 0 && link('See findings', '#findings')]));
  }

  function theftLogsCard() {
    const l = state.theft_logs, off = !l?.on, found = (l?.refusals.length || 0) + (l?.short.length || 0);
    const SAID = {found:'Found', 'not seen':'Not seen', unknown:'Unknown', waiting:'Reading'};
    return card('Signs of password theft in Windows logs', !live() ? 'Live only' : off ? 'Off' : found ? plural(found, 'thing') + ' to look at' : [l.chrome, l.tasks].includes('unknown') ? 'Partly unknown' : l.chrome === 'waiting' ? 'Reading' : 'Nothing seen', off ? '' : found || [l.chrome, l.tasks].includes('unknown') ? 'warn' : '', '',
      off ? [] : [['Chrome refused its key', SAID[l.chrome] + (l.chrome_more ? ', more than 50 times' : '')], ...(l.chrome_since ? [['Chrome known since', stampText(l.chrome_since * 1000)]] : []), ['Tasks deleted within a minute', SAID[l.tasks]], ...(l.since ? [['Tasks known since', stampText(l.since * 1000)]] : []), ...(l.checked ? [['Chrome checked', time(l.checked)]] : [])],
      off ? 'Reads the last day of two ordinary Windows logs: when Chrome refused to hand over its key, and scheduled tasks that were made and deleted within a minute. It changes no Windows setting.'
        : (l.why ? 'Tasks: ' + l.why + ' ' : '') + 'Not seen does not prove that nothing was taken. A program that only copies the password files leaves no trace here.',
      ...(off ? [h('button', {type:'button', class:'w-btn', disabled:!live() || state.paused || !state.rows, 'data-key':'theft-logs-on', on:() => act('theft-logs-on')}, 'Turn on')]
        : [button('Turn off', 'theft-logs-off'), found > 0 && link('See findings', '#findings')]));
  }

  // ---- Setup --------------------------------------------------------------
  function drawSetup() {
    const map = state.map || {}, feeds = state.feeds || {}, u = state.update, apps = state.apps || [], st = state.startup || {}, ollama = apps.find(a => a.id === 'ollama')?.found;
    part('w-setup', [state.setup, map, feeds.on, feeds.busy, (feeds.failed || []).length, u, st, ollama, state.saving, state.build, live(), state.storage_note, state.leftovers, state.theft_logs, state.paused, Boolean(state.rows)], () => [
      card('Background protection', state.setup ? 'Set up' : 'Not set up', state.setup ? 'good' : 'warn', '', [], state.setup ? 'Suricata, Npcap, daily rules, temporary blocking and Defender Network Protection were installed by the setup file. Sensors shows whether each one is reporting.'
        : 'Open your MEGALODON folder and double-click Setup-MEGALODON-Windows. Type 1 and press Enter. Windows asks for permission once, and Npcap shows its own license.', state.setup && link('Check sensors', '#sensors')),
      card('Updates', u.running ? 'Updating' : u.offer ? 'New version available' : state.build ? 'Version ' + state.build : 'Manual', state.build ? 'good' : '', '', [], u.message || (state.build ? 'One button checks for a new app version and new traffic rules. You approve each one.'
        : 'This copy was not installed from an unchanged Git copy of main, so only the rules update here. To update the app, download the latest version, double-click Setup-MEGALODON-Windows and answer Y when it offers the newest version.'),
        h('button', {type:'button', class:'w-btn w-main', disabled:u.running || !live(), 'data-key':'update', on:() => act('update')}, u.running ? 'Updating…' : 'Update now'), u.reopen && button('Open new version', 'reopen', undefined, true)),
      card('Starting MEGALODON', 'Double-click', 'good', '', [['Protection', state.setup ? 'Starts with Windows' : 'Not set up'], ['Ollama', !ollama ? 'Not installed' : st.ollama ? 'Starts with MEGALODON' : 'You start it'], ['New versions', st.check ? 'Checked at start' : 'Checked when you ask']],
        'The desktop icon opens MEGALODON and always follows updates. Checking for a new version contacts GitHub and installs nothing by itself.', button('Put icon on desktop', 'icon'),
        ollama && button(st.ollama ? 'Don’t start Ollama' : 'Start Ollama too', 'startup', 'ollama'), state.build && button(st.check ? 'Stop checking at start' : 'Check updates at start', 'startup', 'check')),
      card('Map locations', {off:'Off', working:'Working', ready:'On', failed:'Needs a retry'}[map.status] || 'Off', map.status === 'ready' ? 'good' : map.status === 'failed' ? 'warn' : '', '', map.month ? [['Location file', map.month], ['Your exit', map.anchor?.label || 'Not placed']] : [],
        map.message || (map.status === 'ready' ? 'Places come from DB-IP.com and are approximate. The file refreshes monthly while this is on.' : 'Puts connections on the globe. Downloads a free file from DB-IP (about 60 MB) and asks api64.ipify.org for your public address.'),
        map.status === 'ready' ? button('Turn off and delete', 'map-off') : h('button', {type:'button', class:'w-btn', disabled:map.status === 'working', 'data-key':'map-on', on:() => act('map-on')}, map.status === 'failed' ? 'Try again' : 'Turn on')),
      card('Security feeds', !feeds.on ? 'Off' : feeds.busy ? 'Updating' : feeds.failed?.length ? 'Partly read' : 'On', !feeds.on ? '' : feeds.failed?.length ? 'warn' : 'good', '', [],
        feeds.on ? 'The world incident map and security news update by themselves while MEGALODON is open. INTEL shows when each publisher was last read.' : 'Adds the world incident map and security news to INTEL. Reads public lists from five fixed publishers and sends nothing about this PC.',
        feeds.on ? button('Turn off', 'feeds-off') : button('Turn on', 'feeds-on', undefined, true), link('Open INTEL', '#intel/map')),
      card('Saved counts', state.saving ? 'Saving' : 'Off', state.saving ? 'good' : '', '', [], state.storage_note || 'Keeps 24 hours of connection counts on this PC. No app names or addresses.', h('button', {type:'button', class:'w-btn', disabled:!live(), 'data-key':'save', on:() => act('save', !state.saving)}, state.saving ? 'Stop saving' : 'Start saving'), link('See history', '#evidence/history')),
      leftoversCard(),
      theftLogsCard(),
    ]);
    el('w-apps-note').textContent = state.apps_checked ? 'Checked at ' + time(state.apps_checked) + '. Installs run in their own window through Windows Package Manager, and each app keeps its own license.' : 'Checking…';
    const ROLE = {core:'Part of protection', used:'Used by MEGALODON', beside:'Works on its own'};
    part('w-apps', apps, () => apps.map(a => h('section', {class:'w-card'}, h('header', {}, h('h3', {}, a.name), chip(a.found ? a.note || 'Installed' : 'Not installed', a.found && a.note !== 'Not running' ? 'good' : '')), h('p', {}, a.what), h('p', {class:'w-quiet'}, ROLE[a.role]),
      h('div', {class:'w-actions'}, a.open && button('Open', 'open', a.id), a.install && button('Install', 'install', a.id), !a.found && a.role === 'core' ? h('span', {class:'w-hint'}, 'Comes with the setup file') : button('Website', 'site', a.id)))));
    part('w-tools', state.tools, () => state.tools.map(t => h('section', {class:'w-card'}, h('header', {}, h('h3', {}, t.name)), h('p', {}, t.what), h('div', {class:'w-actions'}, button('Open', 'open', t.id)))));
  }

  // ---- Guardian -----------------------------------------------------------
  const LEVEL = {watch:'good', look_today:'warn', act_now:'bad'};
  const sizeGB = bytes => (bytes / 1e9).toFixed(1) + ' GB';
  function drawGuardian() {
    const g = state.guardian, a = g.advice, t = g.traps, demo = !live(), asking = g.doing === 'ask', testing = g.doing === 'test';
    const mode = demo ? 'Demo: this advice is about made-up findings. Switch to Live for this PC.' : !state.rows ? 'Waiting for the first reading.' : '';
    if (el('w-g-mode').textContent !== mode) el('w-g-mode').textContent = mode;
    const quiet = !a.findings.length;
    part('w-advice', [a, demo, g.model, g.failed, asking, testing, g.answered], () => [
      h('header', {}, h('h3', {}, quiet ? 'Nothing to act on' : 'Advice'), chip(g.answered ? 'Rules + local AI' : 'Fixed rules', '')),
      quiet ? h('p', {}, 'No finding is waiting. That does not prove this PC is clean: it covers what this window can see.') : null,
      !quiet && h('div', {class:'w-g-level', 'data-tone':LEVEL[a.level]}, h('b', {}, a.headline), h('span', {}, a.raised_by_model ? 'The local AI sees this as more urgent than the rules do.' : plural(a.findings.length, 'kind') + ' of finding' + (a.left_out ? ', and ' + a.left_out + ' more' : ''))),
      g.answered && a.explanation && h('blockquote', {class:'w-g-says'}, h('p', {}, a.explanation), h('footer', {}, 'Written by ' + g.model + ' on this PC at ' + time(g.answered) + '. It can be wrong.')),
      g.answered && a.explanation_left_out && h('p', {class:'w-hint'}, 'The AI’s own explanation was left out because ' + a.explanation_left_out + '.'),
      !quiet && [h('h4', {}, 'What was seen'), h('ul', {class:'w-g-seen'}, a.findings.map(f => h('li', {}, chip(NAME[f.severity], TONE[f.severity]), h('span', {}, f.means), h('small', {}, (f.count > 1 ? '×' + count(f.count) : '') + (f.minutes_ago === null ? '' : ' ' + (f.minutes_ago < 2 ? 'just now' : f.minutes_ago < 90 ? f.minutes_ago + ' min ago' : Math.round(f.minutes_ago / 60) + ' h ago')))))),
        h('h4', {}, 'What to do, in order'), h('ol', {class:'w-g-steps'}, a.steps.map(s => h('li', {}, s.text, s.by.includes('model') && !s.by.includes('rules') ? h('small', {}, ' Added by the AI') : null)))],
      g.failed && h('p', {class:'w-warn', role:'status'}, g.failed + (quiet ? '' : ' The advice above comes from the rules.')),
      asking && h('p', {class:'w-hint', role:'status'}, 'The local AI is reading the findings…'),
      h('div', {class:'w-actions'}, !quiet && g.model && h('button', {type:'button', class:'w-btn w-main', disabled:asking || testing, 'data-key':'guardian-ask', on:() => act('guardian-ask')}, asking ? 'Asking…' : g.answered ? 'Ask again' : 'Ask the local AI'),
        !quiet && link('See the findings', '#findings'), !quiet && !demo && button('I looked at these', 'guardian-done')),
      h('p', {class:'w-hint'}, a.note)]);
    const hit = t.touched.length;
    part('w-traps', [t, demo], () => [h('header', {}, h('h3', {}, 'Traps: decoy files'), chip(hit ? plural(hit, 'file') + ' touched' : t.on ? 'Watching ' + t.count : 'Not set', hit ? 'bad' : t.on ? 'good' : '')),
      h('p', {}, t.on ? 'These look like saved passwords, keys and wallet words, and hold only random text. Nobody has a reason to touch them.' : 'Puts five made-up files, such as passwords.txt, in a new “Account backups” folder in your user folder. If one is changed or deleted, you hear about it here.'),
      t.on && facts([['Folder', t.folder], ['Changed or deleted', 'Reported'], ['Only opened', t.reads ? 'Reported. A virus scan can also cause it.' : 'Not seen. Windows does not record it here.']]),
      hit > 0 && h('ul', {class:'w-g-seen'}, t.touched.map(x => h('li', {}, chip(NAME[x.level], TONE[x.level]), h('span', {}, x.title + ': ' + x.file), h('small', {}, stampText(x.at * 1000))))),
      h('div', {class:'w-actions'}, !t.on ? button('Set decoy files', 'traps-on', undefined, true) : [hit > 0 && button('It was me, watch again', 'traps-mine'), button('Remove them', 'traps-off')]),
      h('p', {class:'w-hint'}, 'They are checked while MEGALODON is open. A change made while it was closed shows the next time you open it.')]);
    part('w-ai', [g.model, g.models, g.problem, g.looked, g.doing, g.progress, g.test], () => {
      const names = g.models.map(m => m.name), gone = g.model && g.looked && !names.includes(g.model);
      const pick = h('select', {'data-key':'g-pick', 'aria-label':'Local model'}, g.models.map(m => h('option', {value:m.name, selected:m.name === g.model}, m.name + ' · ' + sizeGB(m.size))));
      return [h('header', {}, h('h3', {}, 'Local AI'), chip(g.model ? gone ? 'Not found' : 'On' : 'Off', g.model ? gone ? 'warn' : 'good' : '')),
        h('p', {}, g.model ? g.model + ' explains findings and may reorder the steps. In Live it answers by itself when something new needs a look.' : 'A model in Ollama can explain how findings fit together. It runs on this PC. The advice works without it.'),
        h('p', {class:'w-hint'}, 'It is told the kind of finding, how serious, how many and how long ago. It is never told app names, addresses or files.'),
        names.length ? h('div', {class:'w-actions'}, pick, h('button', {type:'button', class:'w-btn' + (g.model ? '' : ' w-main'), 'data-key':'guardian-model', on:() => act('guardian-model', pick.value)}, g.model ? 'Switch' : 'Use this model'))
          : h('p', {class:'w-warn'}, !g.looked ? 'Looking for Ollama…' : g.problem || 'Ollama is running but has no model yet. In a terminal, run: ollama pull qwen3.5:4b'),
        g.model && h('div', {class:'w-actions'}, h('button', {type:'button', class:'w-btn', disabled:Boolean(g.doing) || gone, 'data-key':'guardian-test', on:() => act('guardian-test')}, g.doing === 'test' ? 'Testing ' + (g.progress || '…') : 'Test it with made-up attacks'), button('Turn off', 'guardian-off')),
        g.test && [h('p', {}, h('b', {}, g.test.fits + ' of ' + g.test.total + ' answers fit'), ' · ' + time(g.test.at)),
          h('ul', {class:'w-g-seen'}, g.test.cases.map(c => h('li', {}, chip(c.fits ? 'Fits' : c.level ? 'Does not fit' : 'No answer', c.fits ? 'good' : 'warn'), h('span', {}, c.name, c.problem && h('small', {}, ' ' + c.problem)), h('small', {}, c.seconds + ' s')))),
          h('p', {class:'w-hint'}, g.test.fits < g.test.total - 1 ? 'This model missed several. Try a larger one. The rules still keep their steps and urgency.' : g.test.note)]];
    });
  }

  // ---- Evidence -----------------------------------------------------------
  const TCP = [['app','Application'],['pid','PID','n'],['type','Type'],['local','Local endpoint'],['remote','Remote endpoint'],['state','State'],['scope','Scope']];
  const evidence = {tab:'connections', sort:null, query:'', limit:300,
    tabs:() => live() ? {connections:['Connections', TCP, 'All adapters, including connections inside this PC. A single reading cannot show who started a connection.'],
      listeners:['Listeners', TCP, 'Apps waiting for a connection. This does not show that another device can reach them.'],
      udp:['UDP', TCP, 'Windows lists only this PC’s side of UDP. The other side is unknown.'],
      history:['History', [['at','Local time'],['a','Established TCP','n'],['b','Listening TCP','n'],['c','Bound UDP','n']], 'Counts every 30 seconds while saving is on, for 24 hours. No app names or addresses.']}
      : {events:['Events', [['at','Offset'],['type','Type'],['from','Source'],['to','Destination'],['bytes','Bytes','n'],['flags','Flags']], 'Made-up packet records in time order.'],
        findings:['Findings', [['at','Offset'],['level','Priority'],['rule','MEGALODON rule'],['from','Source'],['to','Destination']], 'Made-up examples. They do not describe this PC.']},
    data() {
      if (this.tab === 'history') {
        // One formatter per reading so a time-zone change applies on the next refresh.
        const clock = new Intl.DateTimeFormat([], timeOptions);
        return (state.history || []).map(r => {
          const date = new Date(r[0] * 1000);
          return {at:Number.isFinite(date.getTime()) ? clock.format(date) : '—', order:r[0], a:r[1] ?? '—', b:r[2] ?? '—', c:r[3] ?? '—'};
        });
      }
      if (this.tab === 'events') return state.demo.events.map((e, i) => ({at:e[0], order:i, type:e[1], from:e[2], to:e[3], bytes:Number(e[4].replaceAll(',', '')), flags:e[5]}));
      if (this.tab === 'findings') return state.demo.findings.map((e, i) => ({at:e[0], order:i, level:e[1], rule:e[2], from:e[3], to:e[4]}));
      return rows(this.tab);
    },
    shown(list = this.data()) {
      if (this.query) list = list.filter(r => (Object.entries(r).map(([k, v]) => k === 'place' ? v?.label || '' : k === 'port' ? '' : v).join(' ')).toLowerCase().includes(this.query));
      if (this.sort) {
        const [key, down] = this.sort, field = key === 'at' ? 'order' : key;
        list = [...list].sort((a, b) => (typeof a[field] === 'number' && typeof b[field] === 'number' ? a[field] - b[field] : String(a[field]).localeCompare(String(b[field]), undefined, {numeric:true})) * (down ? -1 : 1));
      }
      return list;
    }};
  function show(tab, query) {
    el('w-ev-search').value = query; evidence.query = query.toLowerCase();
    if (location.hash === '#evidence/' + tab) go(); else location.hash = 'evidence/' + tab;
  }
  // Delegate to the stable table body. Bind details to the rendered row, never a sort index.
  const evidenceRecord = Symbol('evidenceRecord');
  function openEvidence(event) {
    if (event.type === 'keydown' && event.key !== 'Enter') return;
    const record = event.target.closest('tr')?.[evidenceRecord];
    if (record) detail(record, evidence.tabs()[evidence.tab][1]);
  }
  el('w-ev-rows').addEventListener('click', openEvidence);
  el('w-ev-rows').addEventListener('keydown', openEvidence);
  function drawEvidence() {
    const tabs = evidence.tabs();
    if (!tabs[evidence.tab]) { evidence.tab = Object.keys(tabs)[0]; evidence.sort = null; }
    const [, columns, hint] = tabs[evidence.tab], records = evidence.data(), total = records.length, list = evidence.shown(records);
    part('w-ev-tabs', [Object.keys(tabs), evidence.tab], () => Object.entries(tabs).map(([id, t]) => h('button', {type:'button', 'data-key':id, 'aria-pressed':String(id === evidence.tab), on:() => { evidence.limit = 300; location.hash = 'evidence/' + id; }}, t[0])));
    part('w-ev-hint', hint, () => hint);
    part('w-ev-head', [evidence.tab, evidence.sort], () => columns.map(([key, name, numeric]) => {
      const on = evidence.sort?.[0] === key, down = evidence.sort?.[1];
      return h('th', {class:numeric ? 'w-num' : null, scope:'col', 'aria-sort':on ? down ? 'descending' : 'ascending' : null},
        h('button', {type:'button', tabindex:'0', 'data-key':key, on:() => { evidence.sort = [key, on && !down]; drawEvidence(); }}, name, on ? down ? '▼' : '▲' : ''));
    }));
    const visible = list.slice(0, evidence.limit);
    part('w-ev-rows', [evidence.tab, visible], () => visible.map((r, i) => {
      if (evidence.tab === 'history') {
        const current = el('w-ev-rows').rows[i], previous = current?.[evidenceRecord];
        if (previous && previous.order === r.order && previous.at === r.at &&
            previous.a === r.a && previous.b === r.b && previous.c === r.c) return current;
      }
      const row = h('tr', {'data-open':true, tabindex:'0', 'data-key':[r.pid, r.type, r.local, r.remote, r.order].join('|')}, columns.map(([key, , numeric]) => h('td', {class:(numeric ? 'w-num' : '') + (r[key] === '—' ? ' w-quiet' : '')}, key === 'pid' ? r.pid || '—' : r[key])));
      row[evidenceRecord] = r;
      return row;
    }));
    const clipped = state.truncated && ['connections', 'listeners', 'udp'].includes(evidence.tab);
    const emptyHistory = state.storage_note || (state.saving ? 'No saved counts available yet.' : 'Turn on “Save counts on this PC” to start a history.');
    const summary = !total ? (evidence.tab === 'history' ? emptyHistory : 'No records.')
      : count(visible.length) + ' of ' + count(list.length) + (list.length !== total ? ' matching' : '') + ' rows. Select one for details.'
        + (clipped ? ' Windows returned more than 4,000 sockets, so the list is cut.' : '') + ' ';
    const more = list.length > visible.length;
    part('w-ev-count', [summary, more], () => [summary, more && h('button', {type:'button', class:'w-btn', 'data-key':'more',
      on:() => { evidence.limit += 1000; drawEvidence(); }}, 'Show more')]);
    el('w-save-box').hidden = !live();
    el('w-save').checked = Boolean(state.saving); el('w-csv').disabled = !list.length;
  }
  el('w-ev-search').addEventListener('input', event => { evidence.query = event.target.value.trim().toLowerCase(); drawEvidence(); });
  el('w-save').addEventListener('change', async event => { if (!await act('save', event.target.checked)) event.target.checked = Boolean(state.saving); });
  function save(name, type, text) {
    const a = h('a', {href:URL.createObjectURL(new Blob([text], {type})), download:name});
    a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 20000);
  }
  const fileTime = () => { const d = new Date(), z = n => String(n).padStart(2, '0'); return d.getFullYear() + z(d.getMonth() + 1) + z(d.getDate()) + '-' + z(d.getHours()) + z(d.getMinutes()); };
  // A leading = + - or @ would run as a formula in a spreadsheet.
  const cell = value => { let t = String(value ?? ''); if (/^[=+\-@\t\r]/.test(t) && typeof value !== 'number') t = "'" + t; return /[",\r\n]/.test(t) ? '"' + t.replaceAll('"', '""') + '"' : t; };
  el('w-csv').addEventListener('click', () => {
    const [name, columns] = evidence.tabs()[evidence.tab];
    save('megalodon-' + name.toLowerCase() + '-' + fileTime() + '.csv', 'text/csv', '\ufeff' + [columns.map(c => c[1]), ...evidence.shown().map(r => columns.map(c => r[c[0]]))].map(r => r.map(cell).join(',')).join('\r\n'));
  });
  function detail(r, columns) {
    el('w-detail-title').textContent = r.app || r.rule || r.at || 'Details';
    el('w-detail-body').replaceChildren(facts([...columns.map(c => [c[1], c[0] === 'pid' ? r.pid || '—' : r[c[0]] ?? '—']), ...(r.place ? [['Approximate place', r.place.label]] : [])]),
      h('div', {class:'w-actions'}, r.host && h('button', {type:'button', class:'w-btn', on:() => { el('w-detail').close(); lookup(r.host); }}, 'Look up address'),
        (r.peer_port || r.port) && h('button', {type:'button', class:'w-btn', on:() => { el('w-detail').close(); lookup(r.type.slice(0, 3).toLowerCase() + ' ' + (r.peer_port || r.port)); }}, 'What is port ' + (r.peer_port || r.port) + '?'),
        r.app && h('button', {type:'button', class:'w-btn', on:() => { el('w-detail').close(); show(evidence.tab, r.app); }}, 'Only this app')));
    el('w-detail').showModal();
  }
  el('w-detail-close').addEventListener('click', () => el('w-detail').close());
  el('w-detail').addEventListener('click', event => { if (event.target === el('w-detail')) el('w-detail').close(); });

  // ---- INTEL --------------------------------------------------------------
  function peers() {
    const map = new Map();
    for (const r of rows('connections')) {
      if (!r.host || r.state !== 'Established' || r.scope === 'Loopback') continue;
      const p = map.get(r.host) || {host:r.host, place:r.place?.label || (r.scope === 'Public' ? 'Not placed' : r.scope), apps:new Set(), ports:new Set(), n:0};
      p.apps.add(r.app); p.ports.add(r.peer_port); p.n++; map.set(r.host, p);
    }
    return [...map.values()].map(p => ({...p, apps:[...p.apps].join(', '), ports:[...p.ports].sort((a, b) => a - b).join(', ')})).sort((a, b) => b.n - a.n || a.host.localeCompare(b.host));
  }
  // Public reports. They are asked for only when the short summary in a reading says they changed.
  let news = null, newsKey = '', mapKey = '', publisher = '';
  async function readNews() {
    const f = state?.feeds, key = f && f.version + '|' + f.on;
    if (!f) return;
    const map = [f.on, f.busy, f.incidents].join();
    if (map !== mapKey) { mapKey = map; incidentAtlas?.load(); }
    if (key === newsKey) return;
    newsKey = key;
    try {
      const reply = await fetch('/feeds');
      if (!reply.ok) throw Error();
      news = await reply.json(); draw();
    } catch { newsKey = ''; }
  }
  const outsideLink = (text, href) => h('a', {href, target:'_blank', rel:'noopener noreferrer'}, text + ' ↗');
  const dayText = day => new Date(day + 'T12:00:00').toLocaleDateString([], {weekday:'short', day:'numeric', month:'short', year:'numeric'});
  const from = id => news?.sources.find(s => s.id === id)?.name || id;
  function drawFeeds() {
    const f = state.feeds || {}, saved = f.incidents > 0 || news?.rows.length > 0;
    const last = Math.max(0, ...(news?.sources || []).map(s => s.fetched)), missed = (f.failed || []).length;
    part('w-in-tabs', intel, () => Object.entries(INTEL).map(([id, name]) => h('button', {type:'button', 'data-key':id, 'aria-pressed':String(id === intel), on:() => { location.hash = 'intel/' + id; }}, name)));
    for (const id of Object.keys(INTEL)) el('w-in-' + id).hidden = id !== intel || (['map', 'news'].includes(id) && !f.on && !saved);
    el('w-feed-start').hidden = !['map', 'news'].includes(intel) || f.on || saved;
    const note = !f.on ? (saved ? 'Automatic updates are off. These are saved copies.' : '') : f.busy ? 'Getting the latest reports…'
      : missed ? plural(missed, 'publisher') + ' could not be read. Saved copies stay, and MEGALODON tries again within an hour.' : last ? 'News checked ' + ago(last) + '. Next check within 6 hours.' : 'Waiting for the first reports.';
    if (el('w-feed-note').textContent !== note) el('w-feed-note').textContent = note;
    part('w-feed-acts', [f.on, saved, f.busy], () => !f.on ? (saved ? button('Turn on updates', 'feeds-on', undefined, true) : null)
      : [h('button', {type:'button', class:'w-btn', disabled:f.busy, 'data-key':'feeds-check', on:() => act('feeds-check')}, 'Check now'), button('Turn off', 'feeds-off')]);
  }
  const headline = r => h('article', {class:'w-story', 'data-from':r.source}, h('div', {}, chip(from(r.source), r.source === 'kev' ? 'warn' : ''), r.about && h('small', {}, r.about)),
    h('p', {}, r.title), h('div', {class:'w-story-links'}, outsideLink(r.source === 'kev' ? r.cves[0] + ' at CISA' : 'Read at ' + from(r.source), r.url), r.source !== 'kev' && r.cves.length > 0 && h('small', {}, r.cves.join(', '))));
  function drawNews() {
    const list = news?.rows || [], query = el('w-news-q').value.trim().toLowerCase();
    const found = list.filter(r => (!publisher || r.source === publisher) && (r.day + ' ' + r.title + ' ' + r.about + ' ' + r.cves.join(' ') + ' ' + from(r.source)).toLowerCase().includes(query));
    part('w-news-who', [publisher, news?.sources.map(s => s.id)], () => [['', 'All'], ...(news?.sources || []).map(s => [s.id, s.name])].map(([id, name]) => h('button', {type:'button', 'data-key':'who' + id, 'aria-pressed':String(id === publisher), on:() => { publisher = id; drawNews(); }}, name)));
    el('w-news-count').textContent = list.length ? 'Showing ' + count(found.length) + ' of ' + plural(list.length, 'headline') : 'No headlines saved yet.';
    part('w-news', [found.map(r => r.url), news?.sources.length], () => found.flatMap((r, i) => [i && found[i - 1].day === r.day ? null : h('h3', {class:'w-day'}, dayText(r.day)), headline(r)]));
    part('w-news-from', news?.sources, () => (news?.sources || []).map(s => h('li', {}, h('b', {}, s.name), ' · ', s.fetched ? s.count + ' shown' + (s.total > s.count ? ' of ' + count(s.total) : '') + (s.edition ? ', edition ' + s.edition : '') + ', read ' + moment(new Date(s.fetched * 1000)) : 'Not read yet',
      s.failed ? '. The last check failed.' : '', h('br'), s.notice + ' ', outsideLink('Terms', s.terms))));
  }
  el('w-news-q').addEventListener('input', () => drawNews());
  el('w-feed-on').addEventListener('click', () => act('feeds-on'));
  function drawSites() {
    part('w-sites', news?.sites, () => tally(news?.sites || [], s => s.topic).map(([topic]) => [h('h3', {class:'w-day'}, topic),
      h('div', {class:'w-sites'}, news.sites.filter(s => s.topic === topic).map(s => h('a', {class:'w-site', href:s.url, target:'_blank', rel:'noopener noreferrer'}, h('b', {}, s.name + ' ↗'), h('small', {}, new URL(s.url).hostname))))]).flat());
  }
  function drawWorld() {
    const f = state.feeds || {}, list = (news?.rows || []).slice(0, 4);
    part('w-world', [f.on, f.busy, list.map(r => r.url)], () => list.length ? list.map(r => h('button', {type:'button', class:'w-row w-find-row', 'data-key':r.url, on:() => { el('w-news-q').value = r.cves[0] && r.source === 'kev' ? r.cves[0] : r.title; publisher = ''; location.hash = 'intel/news'; }}, chip(from(r.source), r.source === 'kev' ? 'warn' : ''), h('span', {}, r.title), h('small', {}, r.day)))
      : f.on ? h('p', {class:'w-empty'}, f.busy ? 'Getting the latest reports…' : 'No headlines saved yet.')
        : h('div', {class:'w-actions'}, h('p', {}, 'Get the world incident map and security news from CISA, NCSC UK and CERT-EU.'), button('Turn on security feeds', 'feeds-on', undefined, true)));
  }
  function drawIntel() {
    drawFeeds();
    if (intel === 'news') drawNews();
    if (intel === 'sites') drawSites();
    const list = live() ? peers() : [];
    el('w-peers-count').textContent = plural(list.length, 'address', 'addresses');
    part('w-peers', [live(), list], () => list.length ? list.slice(0, 300).map(p => {
      const row = h('tr', {'data-open':true, tabindex:'0', 'data-key':p.host, on:() => lookup(p.host)}, h('td', {}, p.host), h('td', {}, p.place), h('td', {}, p.apps), h('td', {}, p.ports), h('td', {class:'w-num'}, p.n));
      row.addEventListener('keydown', e => { if (e.key === 'Enter') lookup(p.host); });
      return row;
    }) : h('tr', {}, h('td', {colspan:'5'}, live() ? 'No open connections outside this PC.' : 'Switch to Live to list real addresses.')));
  }
  let asked = 0;
  async function lookup(text) {
    const mine = ++asked;
    el('w-look-q').value = text; if (room !== 'intel' || intel !== 'lookup') location.hash = 'intel/lookup';
    const box = el('w-answer');
    box.hidden = false;
    let data;
    try { data = await (await fetch('/lookup?q=' + encodeURIComponent(text))).json(); } catch { data = {error:'The lookup did not answer.'}; }
    if (mine !== asked) return; // A newer question replaced this one.
    if (data.error) { box.replaceChildren(h('p', {}, data.error)); return; }
    if (data.kind === 'address') {
      const open = rows('connections').filter(r => r.host === data.value && r.state === 'Established'), place = open.find(r => r.place)?.place.label;
      box.replaceChildren(h('header', {}, h('h3', {}, data.value), chip(data.scope, '')), facts([['Open now', plural(open.length, 'connection')], ['Apps', [...new Set(open.map(r => r.app))].join(', ') || 'None'], ['Approximate place', place || 'Unknown'], ['Ports', [...new Set(open.map(r => r.peer_port))].join(', ') || '—']]),
        h('p', {}, 'An address alone does not show who is behind it or whether it is safe. Big hosting companies share addresses between many sites.'), h('div', {class:'w-actions'}, open.length > 0 && h('button', {type:'button', class:'w-btn', on:() => show('connections', data.value)}, 'Show connections')));
    } else box.replaceChildren(h('header', {}, h('h3', {}, (data.kind === 'port' ? 'Port ' : 'Protocol ') + data.value)), ...data.answers.map(a => h('div', {}, facts([[a.query.transport ? a.query.transport.toUpperCase() : 'Name', a.matches.map(m => [m.service_name || m.keyword, m.description || m.protocol_name].filter(Boolean).join(' · ')).join('; ') || 'No registered name']]))),
      h('p', {}, 'This is the registered use. Any app can use any port, so check the app as well.'));
    el('w-rooms').scrollTop = 0;
  }
  el('w-look').addEventListener('submit', event => { event.preventDefault(); if (el('w-look-q').value.trim()) lookup(el('w-look-q').value.trim()); });

  // ---- Reports ------------------------------------------------------------
  let report = null;
  function syncReport() {
    const mismatch = report && report.mode !== state.mode;
    const source = report?.mode === 'live' ? 'Live' : 'Demo';
    const status = !report ? '' : mismatch
      ? 'The previous ' + source + ' report is hidden. Switch back to save it or make a new report to replace it.'
      : source + ' report created ' + moment(new Date(report.made)) + '. Check Downloads after saving.';
    if (el('w-report-status').textContent !== status) el('w-report-status').textContent = status;
    el('w-report').hidden = Boolean(mismatch);
    el('w-report-print').disabled = el('w-report-json').disabled = !report || mismatch;
  }
  el('w-report-make').addEventListener('click', () => {
    const p = state.protection || {}, list = findings(false);
    report = {made:new Date().toISOString(), mode:state.mode, app_version:state.version, build:state.build || 'manual', watching_since:new Date(state.started * 1000).toISOString(), last_reading:state.at ? new Date(state.at * 1000).toISOString() : null,
      missing_readings:state.gaps || [], paused:state.paused, reading_error:state.error || null, counts:state.counts || null, firewall:state.firewall, protection_set_up:state.setup, background_monitor:p.boot || null, traffic_rules:p.rules || null, defender:p.defender || null,
      leftovers_check:state.leftovers ? {on:state.leftovers.on, checked:state.leftovers.at ? new Date(state.leftovers.at * 1000).toISOString() : null, results:state.leftovers.results, could_not_read:state.leftovers.unread} : null,
      theft_logs:state.theft_logs ? {on:state.theft_logs.on, chrome:state.theft_logs.chrome, chrome_since:state.theft_logs.chrome_since, tasks:state.theft_logs.tasks, tasks_since:state.theft_logs.since, tasks_note:state.theft_logs.why || null} : null,
      findings:list.map(f => ({time:f.at ? stampText(f.at * 1000) : f.time, ...(f.at ? {at:new Date(f.at * 1000).toISOString()} : {}), priority:f.level, title:f.title, subject:f.who, source:f.source})), apps:tally(live() ? outside() : [], r => r.app).map(([app, open]) => ({app, open})), addresses:live() ? peers().map(({host, place, apps, ports, n}) => ({address:host, place, apps, ports, open:n})) : []};
    const table = (head, body) => h('div', {class:'w-scroll'}, h('table', {class:'w-table'}, h('thead', {}, h('tr', {}, head.map(x => h('th', {}, x)))), h('tbody', {}, body.map(r => h('tr', {}, r.map(v => h('td', {}, v)))))));
    const r = report;
    const stopped = live() && (state.error || state.paused || !state.at);
    el('w-report').replaceChildren(h('h2', {}, live() ? 'This PC, ' + moment(new Date(r.made)) : 'Sample report'), h('p', {}, live() ? 'Watching since ' + moment(new Date(r.watching_since)) + '. This covers one session, not everything this PC has done.' : 'Everything in this report is made up.'),
      stopped ? h('p', {class:'w-warn'}, (state.error ? 'Readings failed. ' : state.paused ? 'Readings were paused. ' : 'No reading yet. ') + (state.at ? 'These figures are from ' + moment(new Date(state.at * 1000)) + '. Anything after that is unknown.' : 'Nothing about this PC is known yet.')) : '',
      facts([['Last reading', r.last_reading ? moment(new Date(r.last_reading)) : live() ? 'None' : 'Sample'], ['Established TCP', count(r.counts?.established)], ['Listening TCP', count(r.counts?.listening)], ['Bound UDP', count(r.counts?.udp)], ['Missing readings', r.missing_readings.join(', ') || (!live() ? 'Sample' : stopped ? 'Unknown since the last reading' : 'None in the last reading')], ['Background monitor', !r.protection_set_up ? 'Not set up' : r.background_monitor?.fresh ? 'Running' : 'Not reporting'],
        ['Traffic rules', r.traffic_rules ? count(r.traffic_rules.rules) + ', published ' + (r.traffic_rules.published ? stampText(r.traffic_rules.published) : 'unknown') : 'None found'], ['Defender Network Protection', r.defender?.mode || 'Not confirmed'], ['Windows Firewall', Object.entries(r.firewall || {}).map(e => e[0] + ' ' + (e[1] === null ? 'unknown' : e[1] ? 'on' : 'off')).join(', ') || 'Unknown'],
        ['Password stealer leftovers', !r.leftovers_check?.on ? 'Not checked' : !r.leftovers_check.checked || !Object.keys(r.leftovers_check.results).length ? 'Unknown' : Object.values(r.leftovers_check.results).includes('found') ? 'Found, see below' : Object.values(r.leftovers_check.results).includes('unknown') ? 'Partly unknown' : 'Not seen'],
        ['Theft signs in Windows logs', !r.theft_logs?.on ? 'Not read' : 'Chrome ' + r.theft_logs.chrome + ', tasks ' + r.theft_logs.tasks]]),
      h('h3', {}, 'Findings'), r.findings.length ? table(['Time', 'Priority', 'What', 'Who', 'Source'], r.findings.slice(0, 200).map(f => [f.time, NAME[f.priority] || f.priority, f.title, f.subject, f.source])) : h('p', {}, 'Nothing was flagged in this session. That does not prove the PC is clean.'),
      h('h3', {}, 'Apps with open connections'), r.apps.length ? table(['App', 'Open connections'], r.apps.map(a => [a.app, a.open])) : h('p', {}, 'None.'),
      h('p', {class:'w-hint'}, 'Reports can show which apps you use and who they talk to. Check before sharing.'));
    syncReport();
  });
  el('w-report-print').addEventListener('click', () => print());
  el('w-report-json').addEventListener('click', () => save('megalodon-report-' + fileTime() + '.json', 'application/json', JSON.stringify(report, null, 2)));

  // ---- Help ---------------------------------------------------------------
  el('w-help').append(...[
    ['See which app is using the internet', 'HUD lists the busiest apps. Select one to see each of its connections.', 'Open HUD', '#hud'],
    ['Get advice on what to do', 'Guardian explains the findings, lists the steps in order and can set decoy files as traps.', 'Open Guardian', '#guardian'],
    ['Check something suspicious', 'Findings puts the most important first and explains each one in plain words.', 'Open Findings', '#findings'],
    ['Make sure protection is working', 'Sensors shows when each part last reported. Background monitor should say Running.', 'Open Sensors', '#sensors'],
    ['Update the app and rules', 'One button does both. Close this window and open it from Start afterwards.', 'Open Setup', '#setup'],
    ['Find out what an address or port is', 'INTEL answers from this PC, without asking a website.', 'Look it up', '#intel/lookup'],
    ['See attacks around the world', 'INTEL has the incident map, security news and a list of security websites. Turn on security feeds once.', 'Open the map', '#intel/map'],
    ['Look closer at live traffic', 'Inspect packets, at the top right, runs Suricata on one adapter until you stop it.', 'Open Sensors', '#sensors'],
  ].map(([title, text, action, href]) => h('section', {class:'w-card'}, h('header', {}, h('h3', {}, title)), h('p', {}, text), h('div', {class:'w-actions'}, link(action, href)))));

  // ---- Frame --------------------------------------------------------------
  document.querySelectorAll('[data-act]').forEach(b => b.addEventListener('click', () => act(b.dataset.act)));
  el('w-pause').addEventListener('click', () => act(state?.paused ? 'resume' : 'pause'));
  el('w-inspect').addEventListener('click', () => act(state?.inspect?.active ? 'stop-inspect' : 'inspect'));
  el('w-apps-toggle').addEventListener('click', event => event.target.setAttribute('aria-expanded', String(event.target.getAttribute('aria-expanded') !== 'true')));
  addEventListener('keydown', event => {
    if (event.key === 'F1' && !event.altKey && !event.ctrlKey && !event.metaKey && !event.shiftKey) {
      event.preventDefault();
      if (el('w-detail').open) el('w-detail').close();
      location.hash = 'help';
      tabs.get('help').focus();
      return;
    }
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'f') { event.preventDefault(); if (room !== 'evidence') location.hash = 'evidence'; setTimeout(() => el('w-ev-search').select(), 30); }
    if (event.key === 'Escape' && event.target.matches?.('input[type=search]') && event.target.value) { event.preventDefault(); event.target.value = ''; event.target.dispatchEvent(new Event('input')); }
  });
  function drawFrame() {
    syncReport();
    const demo = !live(), i = state.inspect || {};
    const guidance = demo ? 'Demo uses fictional observations.' :
      'Live shows this PC. Check the reading time and any gaps. Retained alerts cannot establish login outcomes.';
    if (el('w-help-mode').textContent !== guidance) el('w-help-mode').textContent = guidance;
    const receipt = state.startup_revision || 'Unknown revision. Check the installation source.';
    if (el('w-startup').textContent !== receipt) el('w-startup').textContent = receipt;
    document.title = 'MEGALODON · ' + (demo ? 'Demo' : state.paused ? 'Paused' : 'Live');
    document.querySelector('[data-act=live]').setAttribute('aria-pressed', String(!demo));
    document.querySelector('[data-act=demo]').setAttribute('aria-pressed', String(demo));
    el('w-pause').hidden = demo; el('w-pause').textContent = state.paused ? 'Resume' : 'Pause';
    document.querySelector('.w-inspect').hidden = demo;
    el('w-inspect-text').textContent = i.status || 'Inspection off'; el('w-inspect').textContent = i.active ? 'Stop inspection' : 'Inspect packets';
    el('w-inspect').disabled = state.paused || !state.rows;
    const pill = el('w-link');
    pill.className = 'connection ' + (lost || state.error ? 'error' : demo || state.paused ? '' : 'ok');
    pill.textContent = lost ? 'Not connected' : demo ? 'Demo · sample data' : state.error ? 'Stopped' : state.paused ? 'Paused' : state.rows ? 'Live' : 'Starting';
    el('w-clock').textContent = demo ? 'Nothing is read' : state.at ? 'Last reading ' + time(state.at) : 'Waiting for Windows';
    const note = el('w-notice');
    note.textContent = lost ? 'MEGALODON has closed or restarted. Close this window and open it from Start.' : demo ? 'Made-up data. PC-wide Defender settings stay in effect.' : state.error || (state.paused ? 'Paused. Inspection stopped too.' : state.gaps?.length ? 'Windows did not return: ' + state.gaps.join(', ') : state.rows && !state.adapters?.length ? 'No active network adapter.' : 'Reading Windows every 2 seconds. Very short connections can be missed.');
    note.dataset.tone = lost || state.error ? 'bad' : demo || state.paused || state.gaps?.length ? 'warn' : '';
    part('w-rail', (state.apps || []).map(a => [a.id, a.found]), () => (state.apps || []).map(a => h('li', {}, h('button', {type:'button', 'data-key':a.id, on:() => { location.hash = 'setup'; }}, h('i', {class:'w-rail-dot', 'data-on':String(a.found)}), a.name, h('span', {class:'sr-only'}, a.found ? 'installed' : 'not installed')))));
    el('w-about').textContent = 'MEGALODON ' + state.version + (state.build ? ' · build ' + state.build : ' · manual install') + ' · Location data by DB-IP.com when turned on · City lights: NASA Black Marble 2016';
  }
  function draw() {
    if (!state) return;
    readNews();
    drawFrame();
    ({hud:() => { drawHud(); drawWorld(); feed(); }, findings:drawFindings, guardian:drawGuardian, sensors:drawSensors, setup:drawSetup, evidence:drawEvidence, intel:drawIntel}[room] || (() => {}))();
  }
  const stream = new EventSource('/stream');
  stream.onmessage = event => { lost = false; state = JSON.parse(event.data); draw(); };
  stream.onerror = () => { lost = true; if (state?.update?.reopen) window.close(); if (state) { drawFrame(); if (room === 'hud') drawHud(); if (room === 'findings') drawFindings(); if (room === 'sensors') drawSensors(); } else el('w-link').textContent = 'Not connected'; };
  go();
})();
