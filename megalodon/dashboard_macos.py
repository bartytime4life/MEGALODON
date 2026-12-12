"""Mac-specific readiness view; separate from Linux tool management."""
import json

from .macos_readiness import TOOL_IDS
from .dashboard_installers import FORMULAE, mac_download

# The dashboard never executes installation instructions.
CATALOG = (
    ("homebrew", "Homebrew", "Optional package manager; not required for the core.", "https://docs.brew.sh/Installation"),
    ("python", "Python 3.15, 3.14, 3.13, 3.12 or 3.11", "Use one native interpreter with SQLite and venv. A working evaluation already has a Python runtime.", "https://www.python.org/downloads/macos/"),
    ("git", "Git", "Only needed for Git workflows. A reviewed source archive works without Git. The Apple command may be a shim.", "https://git-scm.com/download/mac"),
    ("developer-tools", "Apple developer tools", "For building the Swift setup assistant or supporting development tools. Skip for a prebuilt core wheel.", "https://developer.apple.com/documentation/xcode/installing-the-command-line-tools/"),
    ("wireshark", "Wireshark", "View saved captures separately. Skip capture helpers for the core evaluation.", "https://www.wireshark.org/download.html"),
    ("tshark", "TShark", "Command-line companion in the Wireshark bundle. The MEGALODON offline adapter still requires Linux.", "https://www.wireshark.org/docs/wsug_html_chunked/ChBuildInstallOSXInstall.html"),
    ("ollama", "Ollama", "Runs local models separately. Installing Ollama or downloading Qwen does not enable MEGALODON inference.", "https://ollama.com/download/mac"),
    ("zeek", "Zeek", "Produces network activity logs. No accepted Mac connection to MEGALODON.", "https://zeek.org/get-zeek/"),
    ("suricata", "Suricata", "Produces sensor alerts. Finding it does not confirm an active sensor or imported alerts.", "https://suricata.io/download/"),
    ("clamav", "ClamAV", "Checks files against signatures independently. It does not enable the Linux file inspector.", "https://www.clamav.net/downloads"),
    ("osquery", "osquery", "Reports system inventory. It does not enable Linux host watches.", "https://github.com/osquery/osquery/releases/latest"),
    ("nmap", "Nmap", "No Mac inventory operation is enabled. Skip for the core evaluation.", "https://nmap.org/download"),
    ("lynis", "Lynis", "Reviews system configuration independently. Linux hardening checks remain unavailable.", "https://cisofy.com/lynis/"),
    ("aide", "AIDE", "Compares files against a baseline. Mac baseline management is unavailable here.", "https://aide.github.io/"),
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


# Closed recipes from the fixed FORMULAE list. Never derive a command from a report or DOM text.
BREW_COMMANDS = {key: f"brew install {key}" for key in FORMULAE}

GUIDANCE = {
    "wireshark": "Use the signed Mac disk image and move Wireshark to Applications. For saved files, skip ChmodBPF. Check TShark below before installing anything else.",
    "tshark": "Look inside the Wireshark app bundle first. The Mac check already includes the bundled executable, so changing PATH is unnecessary.",
    "ollama": "Use the Mac app from the publisher. Keep network exposure and cloud features off for local use. No model download or login item is needed for this dashboard.",
    "zeek": "For separate evaluation, use a synthetic offline fixture. Leave interface monitoring and startup services off.",
    "suricata": "Review the package configuration and log destination before separate offline use. Leave live capture and startup services off.",
    "clamav": "Review the FreshClam configuration and signature update policy separately. A scanner without current signatures is not ready. This check cannot verify definitions.",
    "osquery": "Review the publisher package and its service settings. The standalone osqueryi shell needs no fleet enrollment. This check does not query your system tables.",
    "yara": "Use reviewed local rule files only. No rule pack, file scan or upload is started here.",
    "lynis": "Review the audit scope and local report location first. No elevated access or scheduled audit is needed for MEGALODON.",
    "aide": "Choose the files to monitor and a private location for a trusted baseline. Keep any existing baseline until you review changes.",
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
            '<p>Unzip in Finder, open the .command file and choose Install in the Mac dialog. '
            'Stop if macOS blocks it. Homebrew may download or update dependencies.</p>'
            '<p>Prefer Terminal? Review the equivalent command below.</p>'
            f'<code>{BREW_COMMANDS[key]}</code> '
            f'<button type="button" id="macos-copy-{key}" aria-label="Copy install command for {title}">Copy command</button>'
            f'<p id="macos-feedback-{key}" role="status"></p></div>'
        )
    return (
        f'<details><summary>Set up {title}</summary>'
        f'<p id="macos-next-{key}">Check Mac software first, then review the publisher guide.</p>'
        f'{recipe}<p>{GUIDANCE[key]}</p>'
        f'<button type="button" id="macos-recheck-{key}">Check all locations again</button>'
        '</details>'
    )


def _publisher_link(key: str, url: str) -> str:
    if key in FORMULAE or key in ("nmap", "tshark", "developer-tools"):
        label = "Publisher guide"
        style = ""
    else:
        label = "Get for Mac"
        style = ' class="platform-install"'
    return f'<a{style} href="{url}" target="_blank" rel="noopener noreferrer">{label} ↗</a>'


def macos_setup(platform: str) -> str:
    if platform != "darwin":
        return ""
    rows = {
        key: (
            f'<li><div><strong>{title}</strong><p>{note}</p>{_setup_steps(key, title)}</div>'
            f'<span id="macos-presence-{key}" class="macos-presence">Not checked</span>'
            f'{_publisher_link(key, url)}</li>'
        )
        for key, title, note, url in CATALOG
    }
    groups = "".join(
        f'<h4>{heading}</h4><ul class="macos-catalog">'
        + "".join(rows[key] for key in keys) + "</ul>"
        for heading, keys in MAC_GROUPS
    )
    return '''<section class="macos-evaluation" aria-labelledby="macos-software-title">
      <header><p class="eyebrow">MACOS / CORE EVALUATION</p><h3 id="macos-software-title">Prepare your Mac</h3>
      <p>This evaluation is read-only. Native HUD collection, companion installation, capture, firewall and model operations are not accepted on macOS.</p></header>
      <div class="macos-os-summary">
        <div><span>macOS version</span><strong id="macos-version">Not checked</strong></div>
        <div><span>Python process architecture</span><strong id="macos-arch">Not checked</strong></div>
        <div><span>Running Python / SQLite</span><strong id="macos-runtime">Not checked</strong></div>
        <div><span>Hardware and Rosetta</span><strong>Unverified in this view</strong></div>
      </div>
      <p>Python can report a different architecture from the Mac. If the separate native check cannot identify the hardware, retry in ordinary Terminal without elevated privileges. Keep the evaluation on hold if the result stays unknown.</p>
      <h4>Set up optional apps</h4>
      <p>Check this Mac, expand an app, then follow its guide. For supported tools, choose Download installer or Copy command after Homebrew is found. Other buttons open publisher pages. No install runs in this dashboard. Wait five seconds after changes before checking again.</p>
      <h4>Sensor coverage</h4>
      <p id="macos-sensor-scope">Live sensor coverage is unverified. Finding a tool on disk cannot establish that it is running or supplying records.</p>
      <button id="macos-check" class="setup-primary" type="button">Check Mac software</button>
      <p id="macos-check-status" role="status" aria-live="polite">Checks require local dashboard sign-in and run only when clicked.</p>
      <p>Presence checks a small set of system locations, including both Homebrew prefixes. It does not inspect custom or user app directories, check physical CPU/Rosetta, run software, or prove publisher trust. Not seen does not mean not installed.</p>
      <p><strong>Already running this dashboard?</strong> You can use the synthetic evaluation without installing any of the optional apps. A missing optional tool does not block setup.</p>
      ''' + groups + '''
      <h4>macOS permissions and prerequisites</h4>
      <p>Keep Gatekeeper, System Integrity Protection, Privacy &amp; Security and existing firewall protections enabled. No Full Disk Access, BPF helper, launch daemon, Rosetta installation or OS security exception is needed for this evaluation. Scapy and nftables are not checked; the existing Linux integration remains gated. Python and SQLite versions report the running evaluation process, not every installed version.</p>
      <p>Review OS updates and security settings in System Settings manually. This panel never checks or changes their state.</p>
      <p><a href="https://support.apple.com/en-us/108382" target="_blank" rel="noopener noreferrer">macOS Software Update ↗</a> ·
      <a href="https://support.apple.com/guide/mac-help/block-connections-to-your-mac-with-a-firewall-mh34041/mac" target="_blank" rel="noopener noreferrer">Apple firewall guidance ↗</a> ·
      <a href="https://support.apple.com/en-us/102445" target="_blank" rel="noopener noreferrer">Apple app security ↗</a> ·
      <a href="https://github.com/bartytime4life/MEGALODON/blob/main/docs/macos-install-readiness.md" target="_blank" rel="noopener noreferrer">Mac feature and software guide ↗</a></p></section>'''


MACOS_CSS = r'''
#workspace-setup .macos-evaluation { margin:12px 0 24px; padding:18px; border:1px solid var(--settings-line); border-radius:8px; background:var(--settings-surface); }
#workspace-setup .macos-evaluation p { color:var(--settings-muted); line-height:1.5; font-size:.88rem; }
#workspace-setup .macos-os-summary { display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:9px; margin:16px 0; }
#workspace-setup .macos-os-summary>div { display:flex; flex-direction:column; gap:5px; padding:12px; border:1px solid var(--settings-line); border-radius:6px; }
#workspace-setup .macos-os-summary span { color:var(--settings-muted); font-size:.75rem; }
#workspace-setup .macos-catalog { list-style:none; padding:0; margin:12px 0; }
#workspace-setup .macos-catalog li { display:flex; align-items:center; flex-wrap:wrap; gap:8px 14px; padding:12px 0; border-top:1px solid var(--settings-line); }
#workspace-setup .macos-catalog li>div { flex:1 1 220px; min-width:0; }
#workspace-setup .macos-catalog p { margin:3px 0 0; }
#workspace-setup .macos-catalog summary { cursor:pointer; font-weight:600; padding:10px 0; }
#workspace-setup .macos-catalog details[open] { padding:0 12px 12px; border-left:3px solid var(--settings-line); }
#workspace-setup .macos-catalog code { overflow-wrap:anywhere; white-space:normal; }
#workspace-setup .macos-catalog button { min-height:40px; margin:6px 0; }
#workspace-setup .macos-catalog [hidden] { display:none; }
#workspace-setup .macos-catalog a.platform-install { display:inline-flex; align-items:center; box-sizing:border-box; max-width:100%; padding:10px 14px; min-height:44px; border-radius:8px; background:#80e5db; color:#052029; font-weight:700; text-decoration:none; overflow-wrap:anywhere; max-width:100%; box-sizing:border-box; }
#workspace-setup .macos-catalog a.platform-install:hover { background:#b7fff5; }
#workspace-setup .macos-catalog a.platform-install:focus-visible { outline:3px solid #e5aa44; outline-offset:3px; }
#workspace-setup .macos-presence { color:var(--settings-muted); font-size:.8rem; min-width:90px; }
#workspace-setup .macos-catalog a { padding:8px 0; min-height:40px; display:inline-flex; align-items:center; }
'''
# Registry comes from the closed Python report, not from the network.
_MAC_IDS = json.dumps(TOOL_IDS, separators=(",", ":"))
MACOS_JS = r'''
(() => {
  const button = document.getElementById('macos-check');
  if (!button) return;
  const ids = ''' + _MAC_IDS + r''';
  const status = document.getElementById('macos-check-status');
  const recipes = ''' + json.dumps(BREW_COMMANDS) + r''';
  const guided = ''' + json.dumps(list(GUIDANCE)) + r''';
  const get = id => document.getElementById(id);
  function updateSteps(tools) {
    const seen = new Map(tools.map(t => [t.id,t.presence]));
    for (const id of guided) {
      const state = seen.get(id);
      const offer = state === 'not_seen' && seen.get('homebrew') === 'found' && !!recipes[id];
      get('macos-next-'+id).textContent =
        state === 'found' ? 'Location found. Review configuration before reinstalling.' :
        state === 'unknown' ? 'Location unreadable. Check manually before installing.' :
        offer ? 'Check for a custom installation first. If needed, use the Homebrew option below.' :
        state === 'not_seen' ? 'Check for a custom installation first. Use the publisher guide if needed.' :
        'Check Mac software first, then review the publisher guide.';
      if (recipes[id]) {
        get('macos-recipe-'+id).hidden = !offer;
        get('macos-feedback-'+id).textContent = '';
      }
    }
  }
  for (const id of guided) {
    get('macos-recheck-'+id).addEventListener('click', () => button.click());
    if (!recipes[id]) continue;
    get('macos-copy-'+id).addEventListener('click', async () => {
      if (button.disabled || get('macos-recipe-'+id).hidden) return;
      const feedback = get('macos-feedback-'+id);
      try {
        await navigator.clipboard.writeText(recipes[id]);
        feedback.textContent = 'Copied for review in Terminal. Nothing was installed.';
      } catch (_) {
        feedback.textContent = 'Copy unavailable. Select the command above manually.';
      }
    });
  }
  const version = v => typeof v === 'string' && (v === 'unknown' || /^[0-9]{1,3}(?:\.[0-9]{1,4}){1,3}$/.test(v));
  const labels = {found:'Location found',not_seen:'Not seen',unknown:'Unknown'};
  function clear() {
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
    const timer=window.setTimeout(()=>controller.abort(),5000);
    try {
      const response=await fetch('/api/macos-readiness',{headers:{'Accept':'application/json','X-Megalodon-Check':'1'}, cache:'no-store', mode:'same-origin', credentials:'same-origin',redirect:'error',signal:controller.signal});
      if (!response.ok) {
        status.textContent=response.status===403||response.status===401?'Open the read-only Mac evaluation with local sign-in, then try again.':'Check unavailable; wait and try again.';
        return;
      }
      const r=await response.json();
      if (!validate(r)) throw new Error('invalid receipt');
      document.getElementById('macos-version').textContent=r.macos_version;
      document.getElementById('macos-arch').textContent=r.process_arch;
      document.getElementById('macos-runtime').textContent=r.python_version+' / '+r.sqlite_version;
      for (const t of r.tools) document.getElementById('macos-presence-'+t.id).textContent=labels[t.presence];
      updateSteps(r.tools);
      const total=key=>r.tools.filter(t=>t.presence===key).length;
      status.textContent=`Fixed locations · ${total('found')} found · ${total('not_seen')} not seen · ${total('unknown')} unknown. Installation and integration are unverified.`;
    } catch (_) {clear();status.textContent='No current result. Check unavailable or timed out.';}
    finally {window.clearTimeout(timer);button.disabled=false;}
  });
})();
'''
