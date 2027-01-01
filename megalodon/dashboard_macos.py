"""Mac-specific readiness view; separate from Linux tool management."""
import json

from .dashboard_installers import FORMULAE, RECEIPT_JS, mac_download, receipt_panel
from .macos_fixes import FLAWS, SCHEMA as FIXES_SCHEMA
from .macos_readiness import TOOL_IDS

# Fixed publisher links. The dashboard never executes installation instructions.
CATALOG = (
    ("homebrew", "Homebrew", "Optional package manager; not required for the core.", "https://docs.brew.sh/Installation"),
    ("python", "Python 3.15, 3.14, 3.13, 3.12 or 3.11", "Use one native interpreter with SQLite and venv. A working evaluation already has a Python runtime.", "https://www.python.org/downloads/macos/"),
    ("git", "Git", "Only needed for Git workflows. A reviewed source archive works without Git. The Apple command may be a shim.", "https://git-scm.com/download/mac"),
    ("developer-tools", "Apple developer tools", "Xcode or Command Line Tools for Swift builds. Skip for a prebuilt core wheel.", "https://developer.apple.com/documentation/xcode/installing-the-command-line-tools/"),
    ("wireshark", "Wireshark", "View saved captures separately. Skip capture helpers for the core evaluation.", "https://www.wireshark.org/download.html"),
    ("tshark", "TShark", "Wireshark includes this command-line tool. The Mac sample does not import its output.", "https://www.wireshark.org/docs/wsug_html_chunked/ChBuildInstallOSXInstall.html"),
    ("ollama", "Ollama", "Runs local models separately. Installing Ollama or downloading Qwen does not enable MEGALODON inference.", "https://ollama.com/download/mac"),
    ("zeek", "Zeek", "Produces network activity logs. No accepted Mac connection to MEGALODON.", "https://zeek.org/get-zeek/"),
    ("suricata", "Suricata", "Produces sensor alerts. Finding it does not confirm an active sensor or imported alerts.", "https://suricata.io/download/"),
    ("clamav", "ClamAV", "Checks files against signatures independently. The Finder app can verify its private signatures.", "https://formulae.brew.sh/formula/clamav"),
    ("osquery", "osquery", "Reports system inventory independently. The Mac sample does not query it.", "https://github.com/osquery/osquery/releases/latest"),
    ("nmap", "Nmap", "No Mac inventory operation is enabled. Skip for the core evaluation.", "https://nmap.org/download"),
    ("lynis", "Lynis", "Reviews system configuration independently. The Finder app skips audit scripts.", "https://cisofy.com/lynis/"),
    ("aide", "AIDE", "Compares files against a baseline. The Finder app can check four MEGALODON source files.", "https://aide.github.io/"),
    ("yara", "YARA", "Separate file classification utility. No Mac inspector connection.", "https://formulae.brew.sh/formula/yara"),
    ("lulu", "LuLu", "Independent outbound firewall. Changes can affect other apps.", "https://objective-see.org/products/lulu.html"),
    ("knockknock", "KnockKnock", "Review persistent items separately. Check sharing settings before use.", "https://objective-see.org/products/knockknock.html"),
    ("blockblock", "BlockBlock", "Independent background monitor for persistent changes.", "https://objective-see.org/products/blockblock.html"),
)
assert tuple(row[0] for row in CATALOG) == TOOL_IDS


# Display by task without changing the ordered readiness receipt.
MAC_GROUPS = (
    ("Required for the core", ("python",)),
    ("Optional source and build tools", ("git", "homebrew", "developer-tools")),
    ("Separate network tools", ("wireshark", "tshark", "zeek", "suricata", "nmap")),
    ("Separate file and system tools", ("clamav", "yara", "osquery", "lynis", "aide")),
    ("Independent Mac protections", ("knockknock", "blockblock", "lulu")),
    ("Separate local AI runtime", ("ollama",)),
)


# Fixed Homebrew recipes. Never derive a command from a report or DOM text.
BREW_COMMANDS = {key: f"brew install {key}" for key in FORMULAE}

# Independent references never participate in the fixed-location receipt.
REFERENCE_GROUPS = (
    ("Local AI research", (
        ("Qwen3.8", "Optional model for Ollama. Check memory and build compatibility separately. No model is required for setup.", "https://ollama.com/library/qwen3.8"),
        ("MLX-LM", "Standalone Apple silicon research runtime. Keep it in a separate Python environment.", "https://github.com/ml-explore/mlx-lm"),
        ("Qwen4 3-bit", "Experimental community model for MLX-LM. The 32 GB M4 trial needed a specific runtime revision and reached 25.63 GB.", "https://huggingface.co/mlx-community/Qwen4-35B-A3B-3bit/tree/1eb06ea4deb54f888e9b32d5680a4516db8401f4"),
    )),
    ("Optional Python libraries", (
        ("MaxMind DB reader", "The geo extra uses maxminddb to read a separately supplied IP location database.", "https://pypi.org/project/maxminddb/"),
        ("PyYAML", "The knowledge extra uses this library to read YAML. Skip it for core evaluation.", "https://pypi.org/project/PyYAML/"),
    )),
    ("Independent file tools", (
        ("LIEF", "File format library. Installing it separately does not enable Inspect a File on macOS.", "https://lief.re/doc/stable/installation.html"),
        ("Detect It Easy", "Identifies file formats independently of the Mac sample.", "https://github.com/horsicq/DIE-engine/releases"),
    )),
)

GUIDANCE = {
    "python": "If the dashboard is open, first check Running Python / SQLite above. For a fresh setup, choose one native Python from python.org with SQLite and venv. Use Terminal and a browser for the evaluation.",
    "homebrew": "Skip this if you use publisher packages. If a chosen tool needs Homebrew, review the official installation guide, then check locations again.",
    "git": "Skip Git when using a reviewed archive. For a checkout, verify Git is available before choosing a Mac package. The Apple shim alone does not confirm availability.",
    "developer-tools": "For a Swift source build, follow Apple’s Command Line Tools instructions. A prepared core evaluation needs no Xcode installation.",
    "nmap": "Reference only. No Mac inventory integration is available. Leave this out of the core evaluation.",
    "wireshark": "Use the signed Mac disk image and move Wireshark to Applications. For saved files, skip ChmodBPF. Check TShark below before installing anything else.",
    "tshark": "Look inside the Wireshark app bundle first. The Mac check already includes the bundled executable, so changing PATH is unnecessary.",
    "ollama": "Use the Mac app from the publisher. Keep network exposure and cloud features off for local use. No model download or login item is needed for this dashboard.",
    "zeek": "For separate evaluation, use a synthetic offline fixture. Leave interface monitoring and startup services off.",
    "suricata": "Review the package configuration and log destination before separate offline use. Leave live capture and startup services off.",
    "clamav": "In the Finder app, choose Prepare ClamAV & AIDE to download private signatures. Choose Verify offline to recheck them. This location check cannot verify definitions.",
    "osquery": "Review the publisher package and its service settings. The standalone osqueryi shell needs no fleet enrollment. This check does not query your system tables.",
    "yara": "Use reviewed local rule files only. No rule pack, file scan or upload is started here.",
    "lynis": "Review the audit scope and local report location first. No elevated access or scheduled audit is needed for MEGALODON.",
    "aide": "In the Finder app, choose Prepare ClamAV & AIDE after reviewing the source. Choose Verify offline later. Preserve the baseline and investigate any change.",
    "knockknock": "Place the app in Applications. For local review, select Disable VirusTotal integration before scanning. Do not submit files or hashes.",
    "blockblock": "Read the installer’s background service and permission requirements first. Skip this app if you do not want persistent monitoring. No permissions are required by MEGALODON.",
    "lulu": "Review existing firewall management before installing. LuLu uses its own network extension and rules. Do not change firewall settings to complete this evaluation.",
}


def _setup_steps(key: str, title: str) -> str:
    if key not in GUIDANCE:
        return ""
    recipe = ""
    if key in BREW_COMMANDS:
        recipe = (
            f'<div id="macos-recipe-{key}" hidden>'
            f'{mac_download(key, title)}'
            '<p>Unzip in Finder and review the .command file before opening it. '
            'Choose Install in the Mac dialog to proceed. Stop if macOS blocks it. '
            'Homebrew may download or update dependencies.</p>'
            '<p>Prefer Terminal? Review and copy this command instead.</p>'
            f'<code>{BREW_COMMANDS[key]}</code> '
            f'<button type="button" id="macos-copy-{key}" aria-label="Copy install command for {title}">Copy command</button>'
            f'<p id="macos-feedback-{key}" role="status"></p></div>'
        )
    return (
        f'<details><summary>Set up {title}</summary>'
        f'<p id="macos-next-{key}">Check Mac software first, then review the linked guide.</p>'
        f'{recipe}<p>{GUIDANCE[key]}</p>'
        f'<button type="button" id="macos-recheck-{key}">Check all locations again</button>'
        '</details>'
    )


def _catalog_group(heading: str, rows: str) -> str:
    return (
        f'<div class="macos-group"><h4>{heading}</h4>'
        f'<ul class="macos-catalog">{rows}</ul></div>'
    )


def _fixes_panel() -> str:
    rows = "".join(
        f'<li><div><strong>{flaw["cve"]} · the {flaw["role"]}</strong><p>{flaw["what"]}</p>'
        f'<p id="macos-fix-why-{n}"></p></div><span id="macos-fix-answer-{n}" class="macos-presence macos-fix-state">Not checked</span></li>'
        for n, flaw in enumerate(FLAWS))
    pages = sorted({row[2] for flaw in FLAWS for row in flaw["fixed"].values()})
    links = " · ".join(
        f'<a href="{page}" aria-label="Apple security notes {page.rsplit("/", 1)[1]} (opens in new tab)" '
        f'target="_blank" rel="noopener noreferrer">Apple notes {page.rsplit("/", 1)[1]} ↗</a>' for page in pages)
    return '''<section id="macos-fixes" aria-labelledby="macos-fixes-title">
        <h4 id="macos-fixes-title">Known Safari flaws</h4>
        <p id="macos-fixes-answer" class="macos-fixes-answer" role="status" aria-live="polite">Not checked</p>
        <div class="macos-os-summary">
          <div><span>macOS version read</span><strong id="macos-fixes-macos">Not checked</strong></div>
          <div><span>Safari version read</span><strong id="macos-fixes-safari">Not checked</strong></div>
        </div>
        <p id="macos-fixes-next"></p>
        <button id="macos-fixes-check" class="setup-primary" type="button">Check Safari fixes</button>
        <ul class="macos-catalog">''' + rows + '''</ul>
        <details><summary>What does this tell me?</summary>
        <p>It reads two version numbers and compares them with the versions Apple says have the fix. No test page opens, Safari does not start and nothing is sent.</p>
        <p>It cannot tell whether this Mac was already attacked, and it knows these flaws and no others. Installing the fix does not undo a theft. If you think you opened a hacked page, sign out of all sessions on your important accounts: a stolen sign-in can keep working after a password change.</p>
        <p>The same flaws are on the Mac. The reported attacks were on iPhones and iPads. Update even if you use Chrome or Firefox, because other Mac apps show web pages with Apple&#39;s engine.</p>
        <p>The terminal gives the same answer and can save it: <code>megalodon vulns mac</code>.</p>
        <p>''' + links + '''</p></details>
      </section>
      '''


def macos_setup(platform: str) -> str:
    if platform != "darwin":
        return ""
    choices = "".join(
        f'<label id="macos-choice-{key}" hidden><input id="macos-pick-{key}" '
        f'type="checkbox" autocomplete="off" disabled>{title}</label>'
        for key, title, _, _ in CATALOG if key in BREW_COMMANDS
    )
    rows = {
        key: (
            f'<li data-mac-app="{key}"><div><strong>{title}</strong><p>{note}</p>{_setup_steps(key, title)}</div>'
            f'<span id="macos-presence-{key}" class="macos-presence">Not checked</span>'
            f'<a href="{url}" aria-label="Setup guide for {title} (opens in new tab)" target="_blank" rel="noopener noreferrer">Setup guide ↗</a></li>'
        )
        for key, title, note, url in CATALOG
    }
    groups = "".join(
        _catalog_group(heading, "".join(rows[key] for key in keys))
        for heading, keys in MAC_GROUPS
    )
    for heading, entries in REFERENCE_GROUPS:
        groups += _catalog_group(heading, "".join(
            f'<li data-mac-app="reference"><div><strong>{title}</strong><p>{note}</p></div>'
            '<span class="macos-presence">Manual review</span>'
            f'<a href="{url}" aria-label="Guide for {title} (opens in new tab)" '
            'target="_blank" rel="noopener noreferrer">View guide ↗</a></li>'
            for title, note, url in entries
        ))
    options = "".join(
        f'<option value="{heading}">{heading}</option>'
        for heading, _ in MAC_GROUPS + REFERENCE_GROUPS
    )
    return '''<section class="macos-evaluation" aria-labelledby="macos-software-title">
      <header><p class="eyebrow">MACOS / CORE EVALUATION</p><h3 id="macos-software-title">Prepare your Mac</h3>
      <p>Only Python is required for the core. Use the Finder launcher or Terminal to open the sample. Choose optional software by task.</p>
      <p>To review updates, stop the sample and choose <strong>Update MEGALODON</strong> in the Finder app. You can include supported Homebrew tools already installed on this Mac.</p></header>
      ''' + _fixes_panel() + '''<div class="macos-os-summary">
        <div><span>macOS version</span><strong id="macos-version">Not checked</strong></div>
        <div><span>Python process architecture</span><strong id="macos-arch">Not checked</strong></div>
        <div><span>Running Python / SQLite</span><strong id="macos-runtime">Not checked</strong></div>
        <div><span>Hardware and Rosetta</span><strong>Unverified in this view</strong></div>
      </div>
      <button id="macos-check" class="setup-primary" type="button">Check Mac software</button>
      <p id="macos-check-status" role="status" aria-live="polite">Check fixed locations after signing in. No software runs or installs.</p>
      ''' + receipt_panel("megalodon-macos-readiness.json") + '''
      <section id="macos-batch" aria-labelledby="macos-batch-title" hidden>
        <h4 id="macos-batch-title">Optional Homebrew tools</h4>
        <p id="macos-batch-note"></p>
        <fieldset id="macos-batch-options" hidden>
          <legend>Choose tools for one Terminal command</legend>
          <div class="macos-choices">''' + choices + '''</div>
          <code id="macos-batch-command" hidden></code>
          <button id="macos-group-copy" type="button" aria-describedby="macos-batch-command" disabled>Copy command for selected tools</button>
          <span id="macos-batch-feedback" role="status"></span>
        </fieldset>
      </section>
      <details><summary>What does the check cover?</summary>
      <p>Checks run only when clicked and include both Homebrew prefixes. Custom and user app directories are excluded. Not seen does not mean not installed. Manual review entries have no location check. Wait five seconds after changes before checking again.</p>
      <p id="macos-sensor-scope">Live sensor coverage is unverified. A location cannot establish trust, running status or integration. The Python process may differ from the physical CPU. Use the separate native check for Rosetta.</p>
      <p>Native HUD collection, companion installation, capture, firewall and model operations are not accepted on macOS. Selected tools offer an optional setup script or a command to copy when Homebrew is found. You decide what runs in Terminal.</p></details>
      <div class="macos-filters">
        <label>Find software<input type="search" id="macos-search" placeholder="App name or purpose" maxlength="100"></label>
        <label>Task<select id="macos-task"><option value="">All tasks</option>''' + options + '''</select></label>
        <button type="button" id="macos-reset">Show all</button>
      </div>
      <p id="macos-matches" role="status"></p>
      ''' + groups + '''
      <h4>macOS permissions and prerequisites</h4>
      <p>Keep Gatekeeper, System Integrity Protection, Privacy &amp; Security and existing firewall protections enabled. No Full Disk Access, BPF helper, launch daemon, Rosetta installation or OS security exception is needed for this evaluation. Python and SQLite versions report the running evaluation process, not every installed version.</p>
      <p>Review OS updates and security settings in System Settings manually. <strong>Check Safari fixes</strong> reads the macOS and Safari versions. Nothing in this panel changes a setting or installs an update.</p>
      <p><a href="https://support.apple.com/en-us/108382" target="_blank" rel="noopener noreferrer">macOS Software Update ↗</a> ·
      <a href="https://support.apple.com/guide/mac-help/block-connections-to-your-mac-with-a-firewall-mh34041/mac" target="_blank" rel="noopener noreferrer">Apple firewall guidance ↗</a> ·
      <a href="https://support.apple.com/en-us/102445" target="_blank" rel="noopener noreferrer">Apple app security ↗</a> ·
      <a href="https://github.com/bartytime4life/MEGALODON/blob/main/docs/macos-install-readiness.md" target="_blank" rel="noopener noreferrer">Mac feature and software guide ↗</a></p></section>'''


MACOS_CSS = r'''
#workspace-setup .macos-evaluation { margin:12px 0 24px; padding:18px; border:1px solid var(--settings-line); border-radius:8px; background:var(--settings-surface); }
#workspace-setup .macos-evaluation p { color:var(--settings-muted); line-height:1.5; font-size:.88rem; }
#platform-receipt[hidden] { display:none; }
#platform-receipt { margin:12px 0; min-width:0; }
#workspace-setup #platform-save { display:inline-block; padding:12px 16px; border-radius:8px; background:#80e5db; color:#052029; font-weight:700; }
#platform-select { margin-bottom:8px; }
#platform-receipt summary { padding:12px 0; cursor:pointer; }
#platform-json { width:100%; box-sizing:border-box; font:14px/1.5 monospace; }
.macos-catalog select { max-width:100%; min-height:44px; }
#macos-batch { margin:14px 0; padding:14px; border:1px solid var(--settings-line); border-radius:8px; }
#macos-batch h4 { margin:0; }
#macos-batch-options { border:0; padding:0; margin:0; min-width:0; }
#macos-batch-options legend { padding:0; font-weight:600; }
#macos-batch .macos-choices { display:flex; flex-wrap:wrap; gap:4px 16px; margin:6px 0; }
#macos-batch [hidden] { display:none; }
#macos-batch label:not([hidden]) { display:flex; gap:6px; align-items:center; min-height:44px; cursor:pointer; }
#macos-batch input { width:18px; height:18px; min-height:18px; margin:0; }
#macos-batch code:not([hidden]) { display:block; padding:10px 0; overflow-wrap:anywhere; white-space:normal; user-select:all; }
#macos-group-copy { min-height:44px; margin-right:8px; }
#workspace-setup .macos-filters { display:flex; flex-wrap:wrap; gap:12px; align-items:end; margin-top:18px; }
#workspace-setup .macos-filters label { flex:1 1 200px; min-width:0; display:grid; gap:6px; font-size:.85rem; }
#workspace-setup .macos-filters :is(input,select,button) { min-height:42px; min-width:0; max-width:100%; box-sizing:border-box; }
#workspace-setup .macos-filters :is(input,select) { width:100%; }
#workspace-setup .macos-group[hidden], #workspace-setup .macos-catalog li[hidden] { display:none; }
#workspace-setup .macos-group { margin-top:18px; }
#workspace-setup .macos-group h4 { margin:0; }
#workspace-setup .macos-os-summary { display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:9px; margin:16px 0; }
#workspace-setup .macos-os-summary>div { display:flex; flex-direction:column; gap:5px; padding:12px; border:1px solid var(--settings-line); border-radius:6px; }
#workspace-setup .macos-os-summary span { color:var(--settings-muted); font-size:.75rem; }
#macos-fixes { margin:14px 0; padding:14px; border:1px solid var(--settings-line); border-radius:8px; }
#macos-fixes h4 { margin:0; }
#workspace-setup .macos-evaluation p.macos-fixes-answer { font-size:1.15rem; font-weight:700; color:inherit; margin:8px 0; }
#workspace-setup .macos-evaluation p.macos-fixes-answer[data-answer="fix_missing"] { color:#ffb4a8; }
#workspace-setup .macos-evaluation p.macos-fixes-answer[data-answer="not_known"] { color:#e5aa44; }
#macos-fixes-check { min-height:44px; }
#workspace-setup .macos-catalog { list-style:none; padding:0; margin:12px 0; }
#workspace-setup .macos-catalog li { display:flex; align-items:center; flex-wrap:wrap; gap:8px 14px; padding:12px 0; border-top:1px solid var(--settings-line); }
#workspace-setup .macos-catalog li>div { flex:1 1 220px; min-width:0; }
#workspace-setup .macos-catalog p { margin:3px 0 0; }
#workspace-setup .macos-catalog summary { cursor:pointer; font-weight:600; padding:10px 0; }
#workspace-setup .macos-catalog details[open] { padding:0 12px 12px; border-left:3px solid var(--settings-line); }
#workspace-setup .macos-catalog code { overflow-wrap:anywhere; white-space:normal; }
#workspace-setup .macos-catalog button { min-height:40px; margin:6px 0; }
#workspace-setup .macos-catalog [hidden] { display:none; }
#workspace-setup .macos-presence { color:var(--settings-muted); font-size:.8rem; min-width:90px; }
#workspace-setup .macos-catalog a { padding:8px 0; min-height:40px; display:inline-flex; align-items:center; }
#workspace-setup .macos-catalog a.platform-install { display:inline-flex; align-items:center; box-sizing:border-box; max-width:100%; padding:10px 14px; min-height:44px; border-radius:8px; background:#80e5db; color:#052029; font-weight:700; text-decoration:none; overflow-wrap:anywhere; }
#workspace-setup .macos-catalog a.platform-install:hover { background:#b7fff5; }
#workspace-setup .macos-catalog a.platform-install:focus-visible { outline:3px solid #e5aa44; outline-offset:3px; }
'''
# Registry comes from the closed Python report, not from the network.
_MAC_IDS = json.dumps(TOOL_IDS, separators=(",", ":"))
MACOS_JS = r'''
(() => {
  const button = document.getElementById('macos-check');
  if (!button) return;
''' + RECEIPT_JS + r'''
  const ids = ''' + _MAC_IDS + r''';
  const status = document.getElementById('macos-check-status');
  const recipes = ''' + json.dumps(BREW_COMMANDS) + r''';
  const guided = ''' + json.dumps(list(GUIDANCE)) + r''';
  const get = id => document.getElementById(id);
  const search = get('macos-search'), task = get('macos-task');
  const catalog = button.closest?.('.macos-evaluation');
  if (catalog) {
    const groups = Array.from(catalog.querySelectorAll('.macos-group'), group => ({
      group, title:group.querySelector('h4').textContent,
      rows:Array.from(group.querySelectorAll('[data-mac-app]'), row => ({
        row, text:[row.dataset.macApp, row.querySelector('strong').textContent,
                   row.querySelector('p').textContent].join(' ').toLowerCase()
      }))
    }));
    function filter() {
      const query = search.value.trim().toLowerCase();
      let count = 0;
      for (const {group,title,rows} of groups) {
        const before = count;
        for (const {row,text} of rows) {
          row.hidden = (task.value !== '' && task.value !== title) ||
            !(text + ' ' + title.toLowerCase()).includes(query);
          if (!row.hidden) count++;
        }
        group.hidden = count === before;
      }
      get('macos-matches').textContent = count ?
        count + (count === 1 ? ' entry' : ' entries') + ' · Manual review items are optional and unchecked.' :
        'No matches. Try a different name or choose Show all.';
    }
    search.addEventListener('input',filter);
    task.addEventListener('change',filter);
    get('macos-reset').addEventListener('click',()=>{search.value='';task.value='';filter();search.focus();});
    filter();
  }
  // A receipt can narrow this list. Only source-controlled recipe keys enter the command.
  const formulae = Object.keys(recipes);
  const copy = get('macos-group-copy'), preview = get('macos-batch-command');
  const batchFeedback = get('macos-batch-feedback');
  let eligible = [];
  // Keep independent copy controls current across retries and readiness checks.
  const pendingCopies = new WeakMap();
  function resetCopy(feedback) {
    pendingCopies.delete(feedback);
    feedback.textContent = '';
  }
  async function copyCommand(command, feedback, success) {
    const request = Symbol();
    pendingCopies.set(feedback, request);
    feedback.textContent = '';
    let message = success;
    try {
      await navigator.clipboard.writeText(command);
    } catch (_) {
      message = 'Select the command above and copy it manually.';
    }
    if (pendingCopies.get(feedback) !== request) return;
    pendingCopies.delete(feedback);
    feedback.textContent = message;
  }
  function selection() {
    const selected = eligible.filter(id => get('macos-pick-'+id).checked);
    return selected.length ? 'brew install --formula ' + selected.join(' ') : '';
  }
  function showSelection() {
    const command = selection();
    preview.textContent = command;
    preview.hidden = copy.disabled = !command;
    resetCopy(batchFeedback);
  }
  for (const id of formulae) get('macos-pick-'+id).addEventListener('change', showSelection);
  copy.addEventListener('click', () => {
    const command = selection();
    if (button.disabled || !command || preview.textContent !== command) return;
    return copyCommand(command, batchFeedback,
      'Copied. Review and run in Terminal, then check again after five seconds.');
  });
  function updateSteps(tools) {
    const seen = new Map(tools.map(t => [t.id,t.presence]));
    const brew = seen.get('homebrew') === 'found';
    eligible = formulae.filter(id => brew && seen.get(id) === 'not_seen');
    for (const id of formulae) {
      const pick = get('macos-pick-'+id);
      pick.checked = false;
      pick.disabled = get('macos-choice-'+id).hidden = !eligible.includes(id);
    }
    showSelection();
    get('macos-batch').hidden = tools.length === 0;
    get('macos-batch-options').hidden = !eligible.length;
    get('macos-batch-note').textContent =
      !tools.length ? '' :
      formulae.every(id => seen.get(id) === 'found') ? 'All six tools found at standard locations. Use Prepare ClamAV & AIDE or Verify offline in the Finder app to check the private setup.' :
      !brew ? 'Homebrew could not be verified. Use the individual guides below.' :
      !eligible.length ? 'Check unknown locations manually before installing anything.' :
      'Only tools marked “Not seen” appear here. Check for custom installations first. Homebrew may download or update dependencies.';
    for (const id of guided) {
      const state = seen.get(id);
      const offer = eligible.includes(id);
      get('macos-next-'+id).textContent =
        state === 'found' ? 'Location found. Review configuration before reinstalling.' :
        state === 'unknown' ? 'Location unreadable. Check manually before installing.' :
        offer ? 'Check for a custom installation first. If needed, use the Homebrew option below.' :
        state === 'not_seen' ? 'Check for a custom installation first. Use the linked guide if needed.' :
        'Check Mac software first, then review the linked guide.';
      if (recipes[id]) {
        get('macos-recipe-'+id).hidden = !offer;
        resetCopy(get('macos-feedback-'+id));
      }
    }
  }
  for (const id of guided) {
    get('macos-recheck-'+id).addEventListener('click', () => button.click());
    if (!recipes[id]) continue;
    get('macos-copy-'+id).addEventListener('click', () => {
      if (button.disabled || get('macos-recipe-'+id).hidden) return;
      return copyCommand(recipes[id], get('macos-feedback-'+id),
        'Copied for review in Terminal. Nothing was installed.');
    });
  }
  const version = v => typeof v === 'string' && (v === 'unknown' || /^[0-9]{1,3}(?:\.[0-9]{1,4}){1,3}$/.test(v));
  const labels = {found:'Location found',not_seen:'Not seen',unknown:'Unknown'};
  function clear() {
    showReceipt(null);
    updateSteps([]);
    for (const id of ids) document.getElementById('macos-presence-'+id).textContent='Not checked';
    for (const id of ['macos-version','macos-arch','macos-runtime']) document.getElementById(id).textContent='Not checked';
  }
  function exact(obj, keys) {return obj && typeof obj==='object' && !Array.isArray(obj) && Object.keys(obj).length===keys.length && keys.every(k=>Object.prototype.hasOwnProperty.call(obj,k));}
  function validate(r) {
    return exact(r,['schema','macos_version','process_arch','python_version','sqlite_version','tools']) && r.schema==='macos-evaluation-readiness-v1' &&
      version(r.macos_version) && version(r.python_version) && version(r.sqlite_version) && ['arm64','x86_64','unknown'].includes(r.process_arch) &&
      Array.isArray(r.tools) && r.tools.length===ids.length && r.tools.every((t,i)=>exact(t,['id','presence']) && t.id===ids[i] && typeof t.presence==='string' && Object.prototype.hasOwnProperty.call(labels,t.presence));
  }
  button.addEventListener('click', async () => {
    if (button.disabled) return;
    button.disabled=true; clear(); status.textContent='Checking fixed local locations…';
    const controller=new AbortController();
    // Share one deadline across headers and body. Only the winning read can render.
    let timer;
    const deadline=new Promise((_,reject)=>{
      timer=window.setTimeout(()=>{
        reject(new Error('Mac check timed out'));
        controller.abort();
      },5000);
    });
    try {
      const request=fetch('/api/macos-readiness',{headers:{'Accept':'application/json','X-Megalodon-Check':'1'}, cache:'no-store', mode:'same-origin', credentials:'same-origin',redirect:'error',signal:controller.signal});
      const response=await Promise.race([request,deadline]);
      if (!response.ok) {
        status.textContent=response.status===403||response.status===401?'Open the read-only Mac evaluation with local sign-in, then try again.':'Check unavailable; wait and try again.';
        return;
      }
      const r=await Promise.race([response.json(),deadline]);
      if (!validate(r)) throw new Error('invalid receipt');
      document.getElementById('macos-version').textContent=r.macos_version;
      document.getElementById('macos-arch').textContent=r.process_arch;
      document.getElementById('macos-runtime').textContent=r.python_version+' / '+r.sqlite_version;
      for (const t of r.tools) document.getElementById('macos-presence-'+t.id).textContent=labels[t.presence];
      updateSteps(r.tools);
      showReceipt(r);
      const total=key=>r.tools.filter(t=>t.presence===key).length;
      status.textContent=`Fixed locations · ${total('found')} found · ${total('not_seen')} not seen · ${total('unknown')} unknown. Installation and integration are unverified.`;
    } catch (_) {
      clear();
      status.textContent=controller.signal.aborted ?
        'No current result. Check timed out after five seconds. Choose Check Mac software to retry.' :
        'No current result. Check unavailable.';
    }
    finally {window.clearTimeout(timer);button.disabled=false;}
  });
})();
''' + r'''
(() => {
  const button = document.getElementById('macos-fixes-check');
  if (!button) return;
  const get = id => document.getElementById(id);
  const cves = ''' + json.dumps([flaw["cve"] for flaw in FLAWS]) + r''';
  const words = {fix_installed:'Fix installed', fix_missing:'Fix missing', not_known:'Not known'};
  const answer = get('macos-fixes-answer');
  const own = (o,k) => Object.prototype.hasOwnProperty.call(o,k);
  const text = (v,max) => typeof v === 'string' && v.length > 0 && v.length <= max;
  const version = v => typeof v === 'string' && (v === 'unknown' || /^[0-9]{1,3}(?:\.[0-9]{1,4}){0,3}$/.test(v));
  function valid(r) {
    return r && typeof r === 'object' && r.schema === ''' + json.dumps(FIXES_SCHEMA) + r''' && own(words,r.answer) &&
      text(r.summary,400) && text(r.next_step,600) && version(r.macos_version) && version(r.safari_version) &&
      Array.isArray(r.flaws) && r.flaws.length === cves.length &&
      r.flaws.every((f,i) => f && f.cve === cves[i] && own(words,f.answer) && text(f.why,200)) &&
      // The overall answer must be the worst of the rows: a missing fix wins, then not known.
      r.answer === ['fix_missing','not_known','fix_installed'].find(a => r.flaws.some(f => f.answer === a));
  }
  function show(r, message) {
    answer.textContent = r ? r.summary : message;
    answer.dataset.answer = r ? r.answer : '';
    get('macos-fixes-macos').textContent = r ? r.macos_version : 'Not checked';
    get('macos-fixes-safari').textContent = r ? r.safari_version : 'Not checked';
    get('macos-fixes-next').textContent = r ? r.next_step : '';
    cves.forEach((_,i) => {
      get('macos-fix-answer-'+i).textContent = r ? words[r.flaws[i].answer] : 'Not checked';
      get('macos-fix-why-'+i).textContent = r ? r.flaws[i].why : '';
    });
  }
  button.addEventListener('click', async () => {
    if (button.disabled) return;
    button.disabled = true; show(null, 'Reading the macOS and Safari versions…');
    const controller = new AbortController();
    // One deadline for headers and body, as in the readiness check. A late reply cannot render.
    let timer;
    const deadline = new Promise((_,reject) => {
      timer = window.setTimeout(() => { reject(new Error('timed out')); controller.abort(); }, 5000);
    });
    try {
      const request = fetch('/api/macos-fixes',{headers:{'Accept':'application/json','X-Megalodon-Check':'1'}, cache:'no-store', mode:'same-origin', credentials:'same-origin', redirect:'error', signal:controller.signal});
      const response = await Promise.race([request,deadline]);
      if (!response.ok) {
        show(null, response.status===403||response.status===401 ? 'Not checked. Open the read-only Mac evaluation with local sign-in, then try again.' : 'Not checked. The check is unavailable; wait and try again.');
        return;
      }
      const r = await Promise.race([response.json(),deadline]);
      if (!valid(r)) throw new Error('invalid result');
      show(r);
    } catch (_) {
      show(null, 'Not checked. No result came back. Choose Check Safari fixes to retry.');
    } finally { window.clearTimeout(timer); button.disabled = false; }
  });
})();
'''
