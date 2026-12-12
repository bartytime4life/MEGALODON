"""Mac-specific readiness view; separate from Linux tool management."""
import json

from .macos_readiness import TOOL_IDS

# No direct installer payload URLs, commands, or operational control.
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
)
assert tuple(row[0] for row in CATALOG) == TOOL_IDS


# Display by task without changing the ordered readiness receipt.
MAC_GROUPS = (
    ("Required for the core", ("python",)),
    ("Optional source and build tools", ("git", "homebrew", "developer-tools")),
    ("Separate network tools", ("wireshark", "tshark", "zeek", "suricata", "nmap")),
    ("Separate file and system tools", ("clamav", "osquery", "lynis", "aide")),
    ("Separate local AI runtime", ("ollama",)),
)


def macos_setup(platform: str) -> str:
    if platform != "darwin":
        return ""
    rows = {
        key: (
            f'<li><div><strong>{title}</strong><p>{note}</p></div>'
            f'<span id="macos-presence-{key}" class="macos-presence">Not checked</span>'
            f'<a href="{url}" target="_blank" rel="noopener noreferrer">Publisher guide ↗</a></li>'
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
  const version = v => typeof v === 'string' && (v === 'unknown' || /^[0-9]{1,3}(?:\.[0-9]{1,4}){1,3}$/.test(v));
  const labels = {found:'Location found',not_seen:'Not seen',unknown:'Unknown'};
  function clear() {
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
      const total=key=>r.tools.filter(t=>t.presence===key).length;
      status.textContent=`Fixed locations · ${total('found')} found · ${total('not_seen')} not seen · ${total('unknown')} unknown. Installation and integration are unverified.`;
    } catch (_) {clear();status.textContent='No current result. Check unavailable or timed out.';}
    finally {window.clearTimeout(timer);button.disabled=false;}
  });
})();
'''
