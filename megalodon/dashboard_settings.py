"""Focused Setup navigation, composed once without moving live controls."""
import re
import sys

from .dashboard_installers import WINDOWS_JS, windows_setup
from .dashboard_operations import _take
from .dashboard_macos import macos_setup, MACOS_CSS, MACOS_JS
from .dashboard_router_compatibility import ROUTER_COMPATIBILITY_HTML, ROUTER_COMPATIBILITY_CSS, ROUTER_COMPATIBILITY_JS


def _take_match(html: str, pattern: str) -> tuple[str, str]:
    match = re.search(pattern, html)
    if not match:
        raise AssertionError(f"settings composition missing {pattern}")
    tag = re.match(r"<([a-z][a-z0-9-]*)", match[0])[1]
    depth = 0
    for token in re.finditer(r"</?" + tag + r"\b[^>]*>", html[match.start():]):
        depth += -1 if token[0].startswith("</") else 1
        if depth == 0:
            end = match.start() + token.end()
            return html[:match.start()] + html[end:], html[match.start():end]
    raise AssertionError("unclosed settings control")


def _inside(html: str) -> str:
    return html[html.index(">") + 1:html.rfind("</")]


def _disclosure(title: str, body: str, *, element_id: str = "") -> str:
    identity = f' id="{element_id}"' if element_id else ""
    return f'<details class="settings-disclosure"{identity}><summary>{title}</summary>{body}</details>'


def update_handoff(platform: str) -> str:
    """Fixed platform-specific maintenance guides, never maintenance execution."""
    routes = {
        "linux": ("Linux", "#choose-the-installation-you-are-updating", "#linux-desktop--standard-removal"),
        "win32": ("Windows core evaluation", "#windows-core-evaluation", "#windows-core-evaluation"),
        "darwin": ("macOS core evaluation", "#macos-core-evaluation", "#macos-core-evaluation"),
    }
    label, update_anchor, uninstall_anchor = routes.get(platform, ("Unknown platform", "", ""))
    base = "https://github.com/bartytime4life/MEGALODON/blob/main/"
    update_url = base + "docs/updating.md" + update_anchor
    uninstall_url = base + "UNINSTALL.md" + uninstall_anchor
    desktop_note = (' On Linux, use the installed desktop menu or terminal prompt; the update guide covers older managers.'
                    if platform == "linux" else "")
    return (
        '<section class="settings-update" aria-labelledby="settings-update-title">'
        '<div><h3 id="settings-update-title">Software maintenance</h3>'
        f'<p>{label} · Review the instructions for this installation. '
        'Uninstall starts with review, not deletion. '
        f'Nothing is downloaded or run by the HUD through these guide links.{desktop_note}</p></div>'
        '<nav class="settings-maintenance-actions" aria-label="MEGALODON maintenance guides">'
        f'<a id="update-megalodon" class="setup-primary" href="{update_url}" '
        'target="_blank" rel="noopener noreferrer">Update MEGALODON guide ↗</a>'
        f'<a id="uninstall-megalodon" href="{uninstall_url}" '
        'target="_blank" rel="noopener noreferrer">Uninstall MEGALODON ↗</a></nav></section>'
    )


UBUNTU_UPDATE = """
<section class="ubuntu-maintenance" aria-labelledby="ubuntu-update-title">
  <div class="ubuntu-lead">
    <div><small>UBUNTU &nbsp; / &nbsp; DESKTOP</small>
      <h3 id="ubuntu-update-title">Update center</h3></div>
    <button id="desktop-update-open" class="setup-primary" type="button" disabled
      aria-describedby="desktop-update-note">Update MEGALODON</button>
  </div>
  <p id="desktop-update-note">App only · Opens GNOME Terminal. Your settings and saved evidence stay in place.
    Save your work first. The HUD may restart.</p>
  <ol aria-label="Desktop update steps">
    <li><b>01</b>Check GitHub<span>Type 1 in the terminal</span></li>
    <li><b>02</b>Review the revision<span>Check the commit and test links</span></li>
    <li><b>03</b>Confirm installation<span>Y installs · Enter cancels</span></li>
  </ol>
  <p role="status" id="ubuntu-update-state">Checking desktop availability…</p>
  <details><summary>Update from a terminal instead</summary>
    <code>"$HOME/.local/bin/megalodon-manage" maintenance update</code>
    <p>If GitHub is still checking, wait for the tests and package build to pass, then open the prompt again.</p>
    <p>Verify the selected release after the update.</p>
    <code>"$HOME/.local/bin/megalodon-manage" status</code>
  </details>
  <details><summary>Optional Ubuntu packages and tool checks</summary>
    <p id="ubuntu-update-note">Opens a separate assistant. Enter your password only at the terminal’s sudo prompt.</p>
    <button id="ubuntu-update-open" type="button" disabled aria-describedby="ubuntu-update-note">Open Ubuntu assistant</button>
    <code>"$HOME/.local/bin/megalodon-manage" maintenance ubuntu</code>
    <p>Choose A for the desktop alone. Y includes system updates that may restart services.
    Stop if APT lists Docker or Open WebUI. Non-APT Ollama installations need separate review.</p>
    <p>Ubuntu commands run in order. The assistant stops for an unsafe preview or an error.</p>
    <code>sudo apt-get update --error-on=any<br>apt-get --simulate --no-remove upgrade<br>sudo apt-get --no-remove upgrade<br>sudo apt-get check<br>sudo -k</code>
    <p>The last step expires cached sudo access before the desktop build.
    Model downloads can change previous qualification results.
    If your manager lacks this command, open the update guide below.</p>
  </details>
</section>
"""


def compose_settings(html: str) -> str:
    """Keep every established handler ID while giving settings one active view."""
    html, workspace = _take(html, "workspace-setup")
    content = _inside(workspace)
    content, support = _take(content, "support-config")
    content, apps = _take(content, "apps-connections")
    content, storage = _take(content, "storage-setup")
    content, knowledge = _take(content, "knowledge-setup")
    content, advanced = _take(content, "ops-advanced-setup")
    content, network = _take_match(content, r'<section class="network-setup"[^>]*>')
    content, geography = _take_match(content, r'<section class="ops-location-setup"[^>]*>')
    content, start = _take_match(content, r'<section class="hud-start"[^>]*>')
    content, _ = _take_match(content, r'<section class="ops-setup-shortcuts"[^>]*>')

    start, health = _take_match(start, r'<section class="setup-health"[^>]*>')
    start, software = _take_match(start, r'<section class="setup-software"[^>]*>')
    software, management = _take(software, "tool-management-controls")
    start, account = _take_match(start, r'<section class="setup-account"[^>]*>')
    start, launch = _take_match(start, r'<details class="setup-launch-help"[^>]*>')
    start, data = _take_match(start, r'<details class="setup-actions-card"[^>]*>')

    support, startup = _take(support, "startup-settings")
    support, feedback = _take_match(support, r'<div class="support-config-feedback"[^>]*>')
    support, capture = _take_match(support, r'<section class="support-capture"[^>]*>')
    support, network_defense = _take(support, "support-network-defense")
    support, collectors = _take_match(support, r'<details class="support-collector-settings"[^>]*>')
    support, services = _take_match(support, r'<details class="support-service-settings"[^>]*>')
    services, model = _take_match(services, r'<section aria-labelledby="support-model-title"[^>]*>')
    support, security = _take(support, "support-host-security")
    support, directories = _take_match(support, r'<details class="support-config-locations"[^>]*>')
    support, results = _take_match(support, r'<details class="support-config-results"[^>]*>')

    storage, guidance = _take_match(storage, r'<aside class="storage-guidance"[^>]*>')
    storage, disk = _take_match(storage, r'<section class="storage-disk"[^>]*>')
    storage = storage[:storage.rfind('</section>')] + _disclosure('Choosing a history limit', guidance) + _disclosure('Disk activity and measurement limits', disk) + '</section>'
    for control in ('ki-enabled', 'ki-automatic', 'ki-updates'):
        knowledge = knowledge.replace(f'id="{control}" type="checkbox"', f'id="{control}" type="checkbox" class="settings-switch" role="switch"')

    # The ordinary workflow has one app directory. Rare software references and
    # terminal recipes remain reachable without competing with its live actions.
    software = software.replace('Software, without the guesswork', 'Software reference')
    software = re.sub(r'<p class="setup-download-note">.*?</p>', '', software, flags=re.S)
    apps = apps.replace('Apps &amp; connections', 'Installed apps')
    management = management.replace('Authorize Install, Start and Open', 'Installation session and terminal options')
    health = health.replace('<p class="setup-step">01 / CHECK YOUR COMPUTER</p>', '').replace(
        'Check this computer <span aria-hidden="true">→</span>', 'Check now'
    )
    # Observation definitions are important, but do not belong in the default
    # decision path. The live status and check controls remain visible.
    health = re.sub(r'(<p id="setup-source".*?)(<button id="tool-check-now".*?</p>)',
                    lambda match: _disclosure('Observation details', match[1] + match[2]), health, flags=re.S)

    cards = '''<div class="settings-overview" aria-label="Current setup summary">
      <a href="#support-capture-title"><span>Traffic</span><strong id="settings-traffic-summary">Checking…</strong><small>Review capture settings</small><b aria-hidden="true">↗</b></a>
      <a href="#support-model-title"><span>Local AI</span><strong id="settings-model-summary">Checking…</strong><small id="settings-model-name">Review saved model</small><b aria-hidden="true">↗</b></a>
      <a href="#setup-category-apps"><span>Optional apps</span><strong id="settings-apps-summary">Checking…</strong><small id="settings-apps-detail">Review optional tools</small><b aria-hidden="true">↗</b></a>
      <a href="#startup-settings"><span>At sign-in</span><strong>Startup</strong><small>Review background services</small><b aria-hidden="true">↗</b></a>
      <a href="#reports-automation"><span>Daily briefing</span><strong>Report schedule</strong><small>Choose how often to prepare reports</small><b aria-hidden="true">↗</b></a>
      <a href="#setup-category-storage"><span>Evidence</span><strong>Storage limits</strong><small>Review space and retention</small><b aria-hidden="true">↗</b></a>
    </div>'''
    traffic = '<a href="#router-compatibility-title">Check router and switch placement →</a>' + ROUTER_COMPATIBILITY_HTML + capture + network_defense + _disclosure('Background sensors · Zeek and Suricata',
        _inside(services).split('<div class="support-tool-settings">', 1)[1].rsplit('</div>', 1)[0])
    traffic += _disclosure('Device discovery', network) + _disclosure('IP location data', geography)
    app_body = apps + management + collectors + _disclosure('Host security and threat context', security)
    if sys.platform == 'darwin':
        app_body = macos_setup(sys.platform) + '<div hidden>' + app_body + '</div>'
        overview = ('<h3>System Health Center</h3><p class="health-scope">macOS · Core evaluation</p>'
                    '<p>Use Setup → Apps to check this Mac. Select Check Mac software for runtime versions and fixed-location checks. Choose Update MEGALODON in the Finder app for updates.</p>'
                    '<a href="#macos-software-title">Mac setup and readiness →</a>' + update_handoff(sys.platform)
                    + '<div hidden>' + cards + startup + health + '</div>')
    elif sys.platform == 'win32':
        app_body = windows_setup() + '<div hidden>' + app_body + '</div>'
        overview = ('<h3>System Health Center</h3><p class="health-scope">Windows · Core evaluation</p>'
                    '<p>Local software checks are unsupported in this view. Use Setup → Apps for a manual review and a local receipt. Installation status is unknown.</p>'
                    '<a href="#windows-software-title">Windows downloads →</a>' + update_handoff(sys.platform)
                    + '<div hidden>' + cards + startup + health + '</div>')
    else:
        overview = health + cards + (UBUNTU_UPDATE if sys.platform == "linux" else "") + update_handoff(sys.platform) + startup
    advanced_body = _disclosure('Local sign-in', account) + launch + data + directories + results
    advanced_body += _disclosure('Software reference and publisher guides', software) + advanced
    groups = [
        ('overview', 'Overview', 'System readiness' if sys.platform == 'linux' else 'Your local setup at a glance', overview),
        ('traffic', 'Traffic', 'Capture and local sensors', traffic),
        ('ai', 'Local AI', 'One saved model. A clear connection state.', model + _disclosure('Knowledge and automatic review', knowledge)),
        ('apps', 'Apps', 'The tools you choose to use', app_body),
        ('storage', 'Storage', 'Evidence and retained history', storage),
        ('advanced', 'Advanced', 'Launch, access and uncommon settings', advanced_body),
    ]
    nav = '<nav class="settings-nav" role="tablist" aria-label="Setup categories">' + ''.join(
        f'<a id="settings-tab-{key}" href="#setup-category-{key}" role="tab" aria-controls="setup-category-{key}" aria-selected="{str(index == 0).lower()}" tabindex="{0 if index == 0 else -1}"><span class="settings-nav-number" aria-hidden="true">{index + 1:02}</span>{title}<span aria-hidden="true">›</span></a>'
        for index, (key, title, _, _) in enumerate(groups)) + '</nav>'
    panels = ''.join(
        f'<section id="setup-category-{key}" class="settings-category" data-setup-category="{key}" role="tabpanel" aria-labelledby="settings-tab-{key}"{ " hidden" if index else ""}><header class="settings-category-heading"><h3 tabindex="-1">{title}</h3><p>{subtitle}</p></header>{body}</section>'
        for index, (key, title, subtitle, body) in enumerate(groups))
    opening = workspace[:workspace.index('>') + 1]
    workspace = opening + '''<section id="support-config" class="support-config settings-console" aria-labelledby="setup-title">
      <header class="settings-heading"><div><p class="eyebrow">MEGALODON / THIS COMPUTER</p><h2 id="setup-title" tabindex="-1">Setup<span class="settings-local">Local</span></h2><h4 id="support-config-title" class="sr-only" tabindex="-1">Configure local tools</h4></div><button type="button" id="support-config-close" class="button-secondary">Return to HUD <span aria-hidden="true">↗</span></button></header>
      ''' + feedback + '<div class="settings-layout">' + nav + '<div class="settings-content">' + panels + '</div></div></section></section>'
    # Preserve the original position of Setup in the workspace stack.
    marker = '<section class="workspace-view" id="workspace-reports"'
    if marker not in html:
        # The source order is stable, but allow a different attribute order.
        match = re.search(r'<section\b[^>]*id="workspace-reports"', html)
        if not match:
            raise AssertionError('settings composition missing next workspace')
        return html[:match.start()] + workspace + html[match.start():]
    return html.replace(marker, workspace + marker, 1)


SETTINGS_CSS = ROUTER_COMPATIBILITY_CSS + r'''
#workspace-setup { --settings-surface:#0c1b25; --settings-line:#263e4c; --settings-muted:#a9bfcc; --settings-teal:#86e4cf; background:#07141d; color:#ecf5f8; }
#workspace-setup [hidden] { display:none!important; }
#workspace-setup .settings-console { margin:0; padding:26px 30px 48px; border:0; border-radius:0; background:transparent; box-shadow:none; font-family:system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif; }
#workspace-setup .settings-heading { display:flex; justify-content:space-between; align-items:center; gap:20px; margin:0 0 18px; }
#workspace-setup .settings-heading .eyebrow { color:#87a4b4; font-size:.67rem; letter-spacing:.16em; margin:0 0 8px; }
#workspace-setup .settings-heading h2 { font-size:2rem; font-weight:650; letter-spacing:-.04em; line-height:1.1; margin:0; }
#workspace-setup .settings-local { display:inline-block; vertical-align:middle; margin-left:14px; padding:4px 8px; border:1px solid #315c56; border-radius:4px; color:#a7decf; font-size:.65rem; font-weight:600; letter-spacing:.02em; }
#workspace-setup .support-config-feedback { padding:10px 14px; margin:0 0 26px; border:1px solid #284350; border-left:3px solid #5b8b89; border-radius:4px; background:#10232d; align-items:center; min-height:44px; }
#workspace-setup .support-config-feedback p { font-size:.81rem; line-height:1.5; max-width:none; }
#workspace-setup .settings-layout { display:grid; grid-template-columns:174px minmax(0,1fr); gap:32px; align-items:start; }
#workspace-setup .settings-nav { display:flex; flex-direction:column; gap:5px; position:sticky; top:0; padding:4px 0; }
#workspace-setup .settings-nav a { display:flex; align-items:center; gap:10px; padding:12px 10px; min-height:46px; color:#a9bfcc; text-decoration:none; font-size:.88rem; font-weight:550; border-radius:4px; border:1px solid transparent; white-space:nowrap; }
#workspace-setup .settings-nav a>span:last-child { margin-left:auto; opacity:.6; }
#workspace-setup .settings-nav-number { font:10px ui-monospace,SFMono-Regular,Consolas,monospace; opacity:.75; }
#workspace-setup .settings-nav a[aria-selected="true"] { color:#baf4e6; background:#16352f; border-color:#315b50; }
#workspace-setup .settings-nav a:hover { color:#e2fff5; background:#112b35; }
#workspace-setup .settings-content { min-width:0; max-width:1100px; }
#workspace-setup .ubuntu-maintenance { padding:clamp(14px,2vw,24px); border:1px solid #356361; border-radius:10px; background:linear-gradient(120deg,#0f2d35,#0a1b27); overflow-wrap:anywhere; }
.ubuntu-maintenance .ubuntu-lead { display:flex; flex-wrap:wrap; gap:14px; align-items:center; justify-content:space-between; }
.ubuntu-maintenance small { font-size:.68rem; letter-spacing:.14em; color:#8feada; font-weight:700; }
.ubuntu-maintenance h3 { font-size:1.35rem; margin:5px 0 0; }
.ubuntu-maintenance ol { padding:0; list-style:none; display:grid; grid-template-columns:repeat(auto-fit,minmax(min(100%,155px),1fr)); gap:8px; margin:16px 0; }
.ubuntu-maintenance li { padding:14px; background:#071923; border-radius:6px; border-top:2px solid #468985; font-weight:650; font-size:.9rem; }
.ubuntu-maintenance li b { color:#8feada; display:block; font:600 .8rem monospace; margin-bottom:10px; }
.ubuntu-maintenance li span { display:block; margin-top:5px; font-weight:400; font-size:.8rem; color:#bbd0da; }
.ubuntu-maintenance p { font-size:.87rem; line-height:1.55; color:#c4d8e1; margin:12px 0 0; }
.ubuntu-maintenance summary { cursor:pointer; padding:14px 0 4px; color:#94dfd4; font-size:.85rem; }
.ubuntu-maintenance code { display:block; padding:10px; background:#06141c; white-space:pre-wrap; user-select:all; }
#ubuntu-update-state { color:#a3ebdd; }
#ubuntu-update-open { margin:12px 0; }
#workspace-setup #desktop-update-open:enabled:hover { background:#aff5df; color:#09251f; }
#workspace-setup #desktop-update-open:disabled { background:#18303d; color:#b4c6ce; border-color:#516974; opacity:1; }
#desktop-update-open, #ubuntu-update-open { max-width:100%; white-space:normal; min-height:46px; padding:12px 18px; border-radius:6px; font-weight:700; }
#workspace-setup .settings-update { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:12px; padding:16px; margin:16px 0; border:1px solid var(--settings-line); border-radius:6px; background:var(--settings-surface); }
#workspace-setup .settings-update > div { min-width:0; flex:1 1 230px; }
#workspace-setup .settings-update h3 { margin:0 0 6px; font-size:1rem; }
#workspace-setup .settings-update p { margin:0; color:var(--settings-muted); font-size:.84rem; line-height:1.5; }
#workspace-setup .settings-maintenance-actions { display:flex; flex-wrap:wrap; gap:8px; }
#workspace-setup .settings-maintenance-actions a { display:inline-flex; align-items:center; min-height:44px; padding:8px 12px; text-decoration:none; border-radius:4px; }
#workspace-setup #uninstall-megalodon { border:1px solid var(--settings-line); color:inherit; }
#workspace-setup .settings-maintenance-actions a:focus-visible { outline:2px solid currentColor; outline-offset:4px; }

#workspace-setup .settings-category { display:block; animation:settings-enter .15s ease-out; }
#workspace-setup .settings-category-heading { margin:0 0 26px; }
#workspace-setup .settings-category-heading h3 { margin:0 0 7px; font-size:1.35rem; font-weight:600; letter-spacing:-.025em; }
#workspace-setup .settings-category-heading p { margin:0; font-size:.85rem; color:var(--settings-muted); }
#workspace-setup :is(button,.companion-button) { font:inherit; font-size:.8rem; font-weight:600; min-height:40px; padding:9px 13px; border:1px solid #3d5c6a; border-radius:4px; background:#132b37; color:#d6e9ef; box-shadow:none; transform:none; text-decoration:none; }
#workspace-setup :is(button,.companion-button):hover:not(:disabled) { border-color:#72b9ad; background:#1b3c43; box-shadow:none; transform:none; }
#workspace-setup :is(.setup-primary,.support-config-primary,.hb-install) { background:#88e0cb; color:#09251f; border-color:#88e0cb; }
#workspace-setup button:disabled { opacity:.5; cursor:not-allowed; }
#workspace-setup :is(input,select,textarea) { max-width:100%; min-height:42px; border:1px solid #3c5867; border-radius:4px; padding:9px 11px; background:#06151e; color:#e1edf2; font:inherit; font-size:.875rem; box-shadow:none; }
#workspace-setup label { font-size:.83rem; font-weight:550; line-height:1.45; }
#workspace-setup :is(a,button,input,select,textarea,summary):focus-visible { outline:3px solid #91e9d6; outline-offset:3px; }
#workspace-setup p { font-size:.85rem; line-height:1.6; color:#bdcfd9; }
#workspace-setup :is(h4,h5,h6) { line-height:1.45; letter-spacing:-.015em; }
#workspace-setup a { color:#9ee7d9; }
#workspace-setup .settings-overview { display:flex; gap:0; margin:0 0 28px; background:#10232d; border:1px solid #294451; border-radius:5px; }
#workspace-setup .settings-overview>a { position:relative; flex:1; min-width:0; display:flex; flex-direction:column; gap:6px; padding:19px 20px; text-decoration:none; color:#e5f3f5; }
#workspace-setup .settings-overview>a+a { border-left:1px solid #294451; }
#workspace-setup .settings-overview span { font-size:.72rem; color:#9bb7c4; }
#workspace-setup .settings-overview strong { font-size:1rem; font-weight:600; overflow-wrap:anywhere; }
#workspace-setup .settings-overview small { font-size:.72rem; color:#98b3c1; overflow-wrap:anywhere; }
#workspace-setup .settings-overview b { position:absolute; right:16px; top:18px; font-size:.85rem; color:#6ca898; }
#workspace-setup .setup-health { border:0; padding:0; background:none; box-shadow:none; }
#workspace-setup .setup-health h3 { font-size:1rem; margin:0 0 5px; }
#workspace-setup .setup-check-actions { margin:15px 0; display:flex; gap:10px; flex-wrap:wrap; }
#workspace-setup .setup-check-status { min-height:1.5em; font-size:.8rem; }
#workspace-setup .setup-check-results {
  display:grid; grid-template-columns:repeat(auto-fit,minmax(min(100%,17rem),1fr)); gap:.65rem;
  align-items:start; margin:12px 0; border:0;
}
#workspace-setup :is(.health-scope,#setup-check-breakdown-title) { color:#a7cdec; font-size:.83rem; overflow-wrap:anywhere; }
#workspace-setup .setup-check-row details { min-width:0; overflow-wrap:anywhere; }
#workspace-setup .setup-check-row details>summary { padding:0; cursor:pointer; }
#workspace-setup .health-dependencies { display:grid; gap:10px; margin-top:12px; font-size:.84rem; }
#workspace-setup .health-dependencies>div { padding:10px 12px; border-left:3px solid #8ba3b5; background:#091722; }
#workspace-setup .health-dependencies>.dependency-not_found { border-color:#ffc579; }
#workspace-setup .health-dependencies>.dependency-executable_found { border-color:#8ce6cf; }
#workspace-setup .health-dependencies span { display:block; margin-top:5px; }
#workspace-setup .health-dependencies a { display:inline-flex; align-items:center; min-height:44px; color:#9cdcff; }
#workspace-setup .setup-check-row summary strong { display:inline; }
#workspace-setup .health-label { display:inline-block; margin-left:.55rem; font-weight:650; color:#c3d2de; }
#workspace-setup .check-ready .health-label { color:#8ce6cf; }
#workspace-setup .check-attention .health-label { color:#ffd28b; }
#workspace-setup .check-failed .health-label,#workspace-setup .setup-check-indicator.is-failed { color:#ffacae; }
#workspace-setup .setup-check-indicator.is-failed { border-color:#af5967; background:#42212c; }
#workspace-setup .setup-check-row summary:focus-visible { outline:2px solid #9ce9e0; outline-offset:4px; }
#workspace-setup .setup-check-row { padding:12px 14px; background:#0c1e29; border:0; margin:0 0 5px; border-radius:3px; }
#workspace-setup .setup-check-row strong { font-size:.85rem; }
#workspace-setup .setup-check-results :is(p,small) { font-size:.79rem; }
#workspace-setup .settings-disclosure,#workspace-setup :is(.support-collector-settings,.support-service-settings,.support-config-locations,.support-config-results,.setup-launch-help,.setup-actions-card,.workflow-advanced) { margin:14px 0 0; padding:0; border:0; background:none; border-radius:0; box-shadow:none; }
#workspace-setup details>summary { min-height:44px; padding:12px 0; font-size:.85rem; color:#b5cdd8; cursor:pointer; }
#workspace-setup details[open]>summary { color:#dff3ef; }
#workspace-setup .settings-disclosure>summary { border-top:1px solid #243b48; }
#workspace-setup :is(.support-capture,.network-setup,.ops-location-setup,.storage-panel,.apps-setup,.setup-account,.setup-software) { border:0; padding:0; margin:0 0 24px; background:none; box-shadow:none; border-radius:0; }
#workspace-setup .support-capture-steps { gap:24px; margin-top:16px; }
#workspace-setup .support-step { display:none; }
#workspace-setup .support-capture-destinations { padding-top:20px; border-top:0; margin-top:0; }
#workspace-setup .support-capture-reading { padding:15px 18px; margin-top:18px; background:#0f2530; border:0; border-radius:4px; }
#workspace-setup .support-capture-reading p { font-size:.8rem; margin:0; }
#workspace-setup .support-capture-reading dd { font-size:1.4rem; }
#workspace-setup .support-capture-reading dl { margin:12px 0; }
#workspace-setup .support-config-note { font-size:.78rem; color:#a9c0cd; }
#workspace-setup .support-tool-settings { grid-template-columns:1fr; gap:24px; }
#workspace-setup .support-tool-settings section+section { border:0; padding:0; }
#workspace-setup .support-config-actions { gap:8px; margin:12px 0; }
#workspace-setup .support-config-section-head h5 { font-size:1rem; }
#workspace-setup .support-config-badge { font-size:.72rem; border-radius:3px; }
#workspace-setup .settings-switch-row { display:flex; align-items:center; gap:14px; justify-content:space-between; padding:17px 18px; background:#102832; border-radius:4px; margin:22px 0; }
#workspace-setup .settings-switch-copy { flex:1; }
#workspace-setup .settings-switch-copy strong { display:block; font-size:.86rem; }
#workspace-setup .settings-switch-copy small { display:block; font-size:.76rem; color:#a5c0cd; margin-top:5px; }
#workspace-setup .settings-switch { appearance:none; -webkit-appearance:none; flex:none; width:44px!important; height:25px; min-height:25px!important; max-width:44px!important; border-radius:20px!important; padding:3px!important; border:1px solid #66818a; background:#263e4a; cursor:pointer; margin:0; }
#workspace-setup .settings-switch:before { content:""; display:block; width:17px; height:17px; border-radius:50%; background:#c0cfd7; transition:transform .15s ease; }
#workspace-setup .settings-switch:checked { background:#67cbb1; border-color:#67cbb1; }
#workspace-setup .settings-switch:checked:before { transform:translateX(18px); background:#072820; }
#workspace-setup .settings-model-state { display:flex; gap:10px; align-items:center; flex-wrap:wrap; margin:18px 0 5px; }
#workspace-setup .settings-model-state strong { font-size:.9rem; color:#c8eadf; }
#workspace-setup .settings-model-state[data-state="retrying"] strong,#workspace-setup .settings-model-state[data-state="error"] strong { color:#ecc68d; }
#workspace-setup .settings-model-fields { display:grid; grid-template-columns:minmax(0,1.7fr) minmax(0,1fr); gap:20px; max-width:750px; }
#workspace-setup .settings-model-fields select { width:100%; max-width:none; }
#workspace-setup #support-model-metrics { font-size:.76rem; }
#workspace-setup .apps-setup .panel-head { padding:0; margin:0 0 17px; background:none; border:0; }
#workspace-setup .apps-setup .panel-head :is(.eyebrow,h3,a) { display:none; }
#workspace-setup .app-changes { margin:0 0 16px; border:1px solid #31505e; border-radius:8px; background:linear-gradient(105deg,#102831,#0c1b25); }
#workspace-setup .app-changes>summary { padding:13px 15px; font-weight:650; color:#edf7fa; }
#app-change-count { display:inline-block; margin-left:8px; padding:3px 9px; border-radius:16px; background:#1b413f; color:#adf2e2; font-size:.76rem; font-weight:600; }
#workspace-setup .app-changes p { margin:0 15px 12px; color:#b9cfd7; font-size:.82rem; line-height:1.5; }
#app-change-list { list-style:none; padding:0; margin:0; }
#app-change-list a { --accent:#d2dce6; position:relative; display:grid; grid-template-columns:minmax(0,1fr) minmax(0,2fr) auto; gap:5px 14px; align-items:center; padding:13px 15px 13px 38px; border-top:1px solid #30505f; color:#edf7fa; font-size:.84rem; text-decoration:none; overflow-wrap:anywhere; }
#app-change-list a:is(:hover,:focus-visible) { background:#173643; }
#app-change-list a::before { content:""; position:absolute; top:1.17rem; left:16px; width:8px; height:8px; border-radius:50%; background:var(--accent); box-shadow:0 0 0 4px #193140; }
#app-change-list a>strong { text-decoration:underline; text-underline-offset:3px; }
#app-change-list time { font-size:.77rem; font-variant-numeric:tabular-nums; color:#b9cfd7; }
.app-transition { color:#c1d3dc; }
.app-transition strong { color:var(--accent); }
#app-change-list .change-green { --accent:#8ce5c0; }
#app-change-list .change-amber { --accent:#ffda95; }
#app-change-list .change-red { --accent:#ffaca8; }
@media (max-width:1050px) {
  #app-change-list a { grid-template-columns:1fr auto; }
  #app-change-list .app-transition { grid-column:1 / -1; grid-row:2; }
}
@media (max-width:480px) {
  #app-change-list a { grid-template-columns:1fr; }
  #app-change-count { display:table; margin:5px 0 0; }
}
#workspace-setup .apps-setup-search { padding:0; margin:0 0 12px; }
#workspace-setup .apps-setup-search>a { display:none; }
#workspace-setup .apps-setup-search label { max-width:440px; }
#workspace-setup .apps-setup .apps-setup-filters { padding:0; margin:0 0 16px; gap:5px; }
#workspace-setup .apps-setup-filters .polish-chip { min-height:34px; font-size:.74rem; padding:6px 9px; border-radius:4px; }
#workspace-setup .apps-setup-cards { padding:0; }
#workspace-setup .apps-setup-card { border:0; margin:0; padding:0; background:none; }
#workspace-setup .apps-setup-card>summary { display:grid; grid-template-columns:20px minmax(0,1fr) auto auto; align-items:center; gap:8px; padding:15px 14px; border-top:1px solid #253e4b; min-height:60px; font-size:.88rem; }
#workspace-setup .apps-setup-card>summary:after { content:"+"; color:#8ab6bb; font-weight:400; }
#workspace-setup .apps-setup-card[open]>summary:after { content:"−"; }
#workspace-setup .apps-setup-card[open] { background:#0c202b; }
#workspace-setup .apps-setup-card[open]>summary { background:#102833; }
#workspace-setup .apps-setup-card .app-inline-status { color:#9dbdc9; font-size:.72rem; font-weight:450; text-align:right; }
#workspace-setup .app-route-name { min-width:0; overflow-wrap:anywhere; }
#workspace-setup .app-route-label { display:block; margin-top:4px; font-size:.75rem; font-weight:500; color:#acd1e6; }
#workspace-setup p.app-route-purpose { border-left:3px solid #61bbac; padding-left:12px; max-width:68ch; }
#workspace-setup .apps-setup-actions button[data-setup-action] { min-height:44px; font-weight:700; }
#workspace-setup .apps-setup-actions button[data-setup-action="download"] { background:#cec1ff; border-color:#cec1ff; color:#241842; }
#workspace-setup .apps-setup-actions button[data-setup-action="start"] { background:#ffda95; border-color:#ffda95; color:#382709; }
#workspace-setup .apps-setup-actions button[data-setup-action="install"] { background:#88e0cb; border-color:#88e0cb; color:#09251f; }
#workspace-setup .apps-setup-actions button[data-setup-action]:enabled:hover { filter:brightness(1.08); }
#workspace-setup .apps-setup-actions button[data-setup-action]:disabled { background:#18303d; color:#b4c6ce; border-color:#516974; opacity:1; }
#workspace-setup .apps-setup-content { padding:0 16px 20px; }
#workspace-setup .apps-setup-content>p { margin:10px 0 16px; }
#workspace-setup .apps-setup-actions { display:flex; align-items:center; gap:8px; flex-wrap:wrap; }
#workspace-setup .apps-setup-actions [data-heartbeat-install] { display:contents; }
#workspace-setup .apps-setup-actions [data-heartbeat-install]>p { flex-basis:100%; }
#workspace-setup .apps-setup-actions .hb-detail { margin:0; }
#workspace-setup .apps-setup-status { padding:12px 0 0; color:#98b5c3; font-size:.75rem; }
#workspace-setup .companion-controls { margin:0; padding:0; }
#workspace-setup .companion-controls :is(details,code,p,a,button) { max-width:100%; }
#workspace-setup .settings-app-advanced { margin-top:10px; }
#workspace-setup .settings-app-advanced>.companion-controls { padding:0; }
#workspace-setup .settings-app-advanced summary { font-size:.78rem; }
#workspace-setup code { overflow-wrap:anywhere; white-space:pre-wrap; font-size:.77rem; }
#workspace-setup .storage-panel .panel-head,#workspace-setup .storage-panel header { padding:0; }
#workspace-setup .storage-policy-layout { grid-template-columns:minmax(0,1fr); }
#workspace-setup .storage-guidance { border:0; padding:0; }
#workspace-setup .ki-settings label { justify-content:space-between; flex-direction:row-reverse; background:#102832; padding:14px 16px; border-radius:4px; font-size:.82rem; gap:20px; }
#workspace-setup .setup-account-actions { margin:12px 0; }
#workspace-setup .polish-presets,#workspace-setup .polish-chips { margin-block:8px; }
@keyframes settings-enter { from { opacity:.65; transform:translateY(3px); } to { opacity:1; transform:none; } }
@media(min-width:1400px) { #workspace-setup .settings-layout { grid-template-columns:190px minmax(0,1fr); gap:46px; } }
@media(max-width:850px) { #workspace-setup .settings-console { padding:20px 18px 36px; } #workspace-setup .settings-layout { grid-template-columns:1fr; gap:24px; } #workspace-setup .settings-nav { flex-direction:row; position:static; gap:5px; overflow-x:auto; padding:3px 3px 9px; max-width:100%; } #workspace-setup .settings-nav a { flex:0 0 auto; padding:9px 11px; min-height:42px; font-size:.8rem; } #workspace-setup .settings-nav-number,#workspace-setup .settings-nav a>span:last-child { display:none; } #workspace-setup .settings-category-heading { margin-bottom:20px; } }
@media(max-width:560px) { #workspace-setup .settings-console { padding:18px 12px 32px; } #workspace-setup .settings-heading h2 { font-size:1.7rem; } #workspace-setup .settings-heading { gap:10px; margin-bottom:16px; } #workspace-setup .settings-heading>button { font-size:.7rem; padding:8px; } #workspace-setup .settings-heading .eyebrow { font-size:.55rem; letter-spacing:.12em; } #workspace-setup .settings-local { margin-left:9px; } #workspace-setup .support-config-feedback { margin-bottom:16px; } #workspace-setup .settings-overview { flex-direction:column; margin-bottom:22px; } #workspace-setup .settings-overview>a { padding:13px 16px; display:grid; grid-template-columns:1fr 1.3fr; gap:5px 15px; } #workspace-setup .settings-overview>a+a { border-left:0; border-top:1px solid #294451; } #workspace-setup .settings-overview strong { font-size:.88rem; grid-column:2; grid-row:1/3; padding-right:15px; align-self:center; } #workspace-setup .settings-overview small { grid-column:1; } #workspace-setup .settings-overview b { right:12px; top:23px; } #workspace-setup .settings-model-fields { grid-template-columns:1fr; gap:3px; } #workspace-setup .support-capture-steps { grid-template-columns:1fr; gap:14px; } #workspace-setup .apps-setup-card>summary { padding-inline:9px; grid-template-columns:18px minmax(0,1fr) auto auto; gap:6px; } #workspace-setup .apps-setup-card .app-inline-status { max-width:95px; } #workspace-setup .apps-setup-content { padding-inline:10px; } #workspace-setup .support-config-actions button { flex:initial; } #workspace-setup .settings-switch-row { padding:14px 12px; } #workspace-setup .support-capture-reading dl { gap:20px; } }
@media(prefers-reduced-motion:reduce) { #workspace-setup * { animation:none!important; transition:none!important; } }
'''

SETTINGS_JS = ROUTER_COMPATIBILITY_JS + r'''
(() => {
 const root=document.getElementById('workspace-setup');if(!root||typeof root.querySelectorAll!=='function')return;
 const panels=[...root.querySelectorAll('[data-setup-category]')],tabs=[...root.querySelectorAll('.settings-nav [role="tab"]')];
 let active='overview';
 function select(key,focus=false){
  if(!panels.some(panel=>panel.dataset.setupCategory===key))return;
  active=key;
  panels.forEach(panel=>panel.hidden=panel.dataset.setupCategory!==key);
  tabs.forEach(tab=>{const selected=tab.getAttribute('aria-controls')==='setup-category-'+key;tab.setAttribute('aria-selected',String(selected));tab.tabIndex=selected?0:-1;});
  if(focus)document.getElementById('setup-category-'+key).querySelector('h3').focus({preventScroll:true});
 }
 function reveal(target,focus=false){
  if(!target||!root.contains(target))return false;
  const panel=target.closest('[data-setup-category]');
  if(panel)select(panel.dataset.setupCategory,false);
  else if(target.id==='setup-title'||target.id==='workspace-setup'||target.id==='support-config-title')select('overview',false);
  for(let parent=target;parent&&parent!==root;parent=parent.parentElement)if(parent.tagName==='DETAILS')parent.open=true;
  if(focus){let candidate=target.matches('input,select,button,a,summary,[tabindex]')?target:target.querySelector('summary,h3,h4,h5,input,button');if(candidate){if(!candidate.matches('input,select,button,a,summary,[tabindex]'))candidate.tabIndex=-1;candidate.focus({preventScroll:true});}}
  return true;
 }
 window.megalodonSettings={reveal,select,get active(){return active;}};
 function fromHash(moveFocus=false){
  const id=(window.location.hash||'').slice(1),target=document.getElementById(id);
  const category=id.startsWith('setup-category-');
  // The workspace router owns focus for the workspace's own history entry.
  reveal(target,moveFocus&&id!=='workspace-setup'&&!category);
  if(moveFocus&&category)document.getElementById('settings-tab-'+id.slice('setup-category-'.length))?.focus({preventScroll:true});
 }
 root.addEventListener('keydown',event=>{
  const index=tabs.indexOf(event.target);if(index<0)return;
  let next=index;if(['ArrowRight','ArrowDown'].includes(event.key))next=(index+1)%tabs.length;
  else if(['ArrowLeft','ArrowUp'].includes(event.key))next=(index+tabs.length-1)%tabs.length;
  else if(event.key==='Home')next=0;else if(event.key==='End')next=tabs.length-1;else return;
  event.preventDefault();tabs[next].focus();tabs[next].click();
 });
 document.addEventListener('click',event=>{const link=event.target.closest?.('a[href^="#"]');if(!link||event.button!==0||event.metaKey||event.ctrlKey||event.shiftKey||event.altKey)return;const target=document.getElementById(link.getAttribute('href').slice(1));if(tabs.includes(link)){event.preventDefault();if(typeof activateWorkspace==='function')activateWorkspace('setup');reveal(target);if(window.location.hash!==link.getAttribute('href'))window.history.pushState(null,'',link.getAttribute('href'));link.focus({preventScroll:true});return;}reveal(target,false);},true);
 window.addEventListener('hashchange',()=>fromHash(true));window.addEventListener('popstate',()=>fromHash(true));fromHash();
 function modelSummary(model, paused) {
   if (!model) return 'Not checked';
   if (model.selection_state === 'none') return 'No model saved';
   if (model.selection_state === 'invalid') return 'Saved profile needs attention';
   if (paused) return 'Analysis paused';
   const test = model.response_test;
   if (model.drift) return 'Check installed version';
   if (test?.state === 'passed' && test.model === model.model && test.compute_mode === model.compute_mode && test.selection_saved) return 'Local test passed';
   if (model.lifecycle?.state === 'retrying') return 'Reconnecting';
   return model.loaded === true ? 'Loaded' : model.loaded === false ? 'Not loaded' : 'Not checked';
 }
 window.addEventListener('megalodon-support-state', event => {
   const value = event.detail;
   if (!value) return;
   const traffic = document.getElementById('settings-traffic-summary');
   const ai = document.getElementById('settings-model-summary');
   if (value.status === 'unavailable') {
     traffic.textContent = ai.textContent = 'Unavailable';
     return;
   }
   const states = {idle:'Not capturing', stopped:'Stopped', starting:'Starting', running:'Capturing', failed:'Needs attention'};
   traffic.textContent = states[value.capture?.state] || 'Unavailable';
   ai.textContent = modelSummary(value.model, value.analysisPaused);
   document.getElementById('settings-model-name').textContent = value.model?.selection_state==='invalid'?'Check saved profile':value.model?.selection_state==='none'||!value.model?.model?'No saved model':'Review saved model';
 });
 function apps() {
   const summary = document.getElementById('settings-apps-summary');
   const detail = document.getElementById('settings-apps-detail');
   const tools = heartbeatState.report?.tools.filter(tool => tool.id !== 'core');
   const stale = heartbeatStale();
   if (stale || !tools?.length) {
     summary.textContent = stale ? 'Status unavailable' : 'Checking…';
     if (detail) detail.textContent = 'Review optional tools';
     return;
   }
   const found = tools.filter(tool => tool.installed === 'yes').length;
   const missing = tools.filter(tool => tool.installed === 'no').length;
   summary.textContent = found + ' of ' + tools.length + ' found';
   if (detail) detail.textContent = missing + ' not found · ' + (tools.length - found - missing) + ' unknown';
 }
 const original=window.megalodonAppsRefilter;window.megalodonAppsRefilter=()=>{original?.();apps();};apps();
})();
'''


# Both evaluation panels use the same catalog and receipt styles.
if sys.platform in ("darwin", "win32"):
    SETTINGS_CSS += MACOS_CSS
    SETTINGS_JS += MACOS_JS if sys.platform == "darwin" else WINDOWS_JS
