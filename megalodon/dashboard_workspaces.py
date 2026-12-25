"""Compose local task views once. Each target keeps one ID and one owner."""

import re

from .dashboard_operations import _take
from .dashboard_settings import _take_match


# Summary fields mirror the same qualified text as the existing reader. No
# inference from missing counts, no second fetch, no retained copy across loads.
_VIEWS = {
    "live": ("What needs attention?", "The globe, traffic and saved findings cover different windows. Missing readings do not mean quiet traffic.",
             (("room-count", "Linked findings", "room-findings-title"),
              ("", "Sensors", "support-apps-title"),
              ("room-coverage", "Saved coverage", "operations-history"),
              ("", "Look up", "lookup-title"))),
    "findings": ("What needs my decision?", "A finding is a lead. Check its source, coverage and linked records before acting.",
                 (("fw-feed-count", "Review queue", "fw-feed"), ("", "Look up", "lookup-title"))),
    "intel": ("What changed here or elsewhere?", "Publisher reports and package names alone cannot establish local exposure.",
              (("", "Incident atlas", "ki-atlas"), ("", "Supplier timeline", "ki-timeline"),
               ("", "Look up", "lookup-title"))),
    "analysis": ("What was recorded?", "Stored rows may be sampled, unlinked or incomplete. Check each source and interval separately.",
                 (("", "Look up", "lookup-title"), ("room-sources", "Stored sources", "operations-history"),
                  ("room-count", "Linked findings", "room-packet-title"),
                  ("", "Reference Library", "reference-title"))),
    "interfaces": ("What am I collecting?", "Installed tools can be idle. A saved result does not prove a sensor is running.",
                   (("workflows-count-collecting", "Collecting", "integrations-title"),
                    ("workflows-count-attention", "Needs review", "integrations-title"),
                    ("", "Placement guide", "router-compatibility-title"))),
    "reports": ("What can I keep or share?", "Exports cover their selected records. Check gaps and private details before sharing.",
                (("", "Report schedule", "reports-automation"),)),
    "setup": ("What should I change?", "Configuration does not confirm collection. Review observations in Sensors.",
              (("", "Capture", "support-capture-title"), ("", "Apps", "setup-category-apps"))),
    "help": ("How do I get this done?", "Instructions describe available workflows. They cannot verify this computer or approve a change.",
             (("", "Glossary", "status-glossary"), ("", "Rule evidence", "defense-matrix"))),
}


def _band(key):
    question, limits, links = _VIEWS[key]
    items = []
    for source, title, target in links:
        value = f'<strong data-reading="{source}">—</strong>' if source else ''
        items.append(f'<a href="#{target}">{value}<span>{title}</span><b aria-hidden="true">↗</b></a>')
    return (f'<div class="task-band" id="task-{key}"><div><strong>{question}</strong>'
            f'<details><summary>What this can’t tell you</summary><p>{limits}</p></details></div>'
            f'<nav aria-label="{question}">{"".join(items)}</nav></div>')


def _fold(label, content):
    return f'<details class="task-fold"><summary>{label}</summary>{content}</details>'


def compose_workspaces(html):
    """Place retained records together. Preserve IDs for links and Back."""
    html, background = _take(html, 'support-apps')
    html, history = _take(html, 'operations-history')
    history, coverage = _take_match(history, r'<section class="telemetry-coverage"[^>]*>')
    history = history.replace('>Activity globe</h3>', '>Stored locations</h3>', 1)
    html, guide = _take(html, 'router-compatibility')
    html = html.replace('id="status-glossary">', 'id="status-glossary" tabindex="-1">', 1)
    # Preserve independently composed native disclosures when present.
    references = ''
    for key, class_name, label in (
        ('help-matrix-details', 'dm', 'Defense Matrix · rule evidence'),
        ('help-lab-details', 'security-lab', 'Practice with synthetic cases'),
    ):
        if f'id="{key}"' in html:
            html, panel = _take(html, key)
            references += panel
        else:
            html, panel = _take_match(html, rf'<section class="{class_name}"[^>]*>')
            references += _fold(label, panel)
    html = html.replace('<details class="help-advanced">',
        _fold('Defense Matrix and practice', '<a href="#defense-matrix">Review rules and evidence</a> · '
              '<a href="#security-lab-title">Try the local lab</a>') + '<details class="help-advanced">', 1)
    html = html.replace('<details class="room-audit-history">', history + '<details class="room-audit-history">', 1)
    html = html.replace('Audit history — may include sample and unlinked rows',
                        'Audit rows · may include sample and unlinked records', 1)
    html = html.replace('<section class="analysis-window"', references + '<section class="analysis-window"', 1)
    html = html.replace('<a class="companion-button" href="#support-apps-title">Start background tools</a>', '', 1)
    html = html.replace('<nav class="workflow-actions"', background + '<nav class="workflow-actions"', 1)
    html = html.replace('<section class="scanner-check"',
                        _fold('Coverage by source', coverage) + _fold('Router and switch placement', guide)
                        + '<section class="scanner-check"', 1)
    html = html.replace('<h3 id="support-apps-title" tabindex="-1">Background tools</h3>',
                        '<h3 id="support-apps-title" tabindex="-1">Collection controls</h3>', 1)
    # Keep read-only references out of the configuration path.
    for pattern, title in (
        ('section class="settings-update"', 'Desktop updates'),
        ('section id="startup-settings"', 'Startup at sign-in'),
        ('div class="ops-investigation"', 'Explore connections and inspect an endpoint'),
        ('section class="network-panel"', 'Local devices and router'),
        ('section class="host-protection"', 'Host protection'),
    ):
        start = '<' + pattern
        if start not in html:
            continue
        _, detail = _take_match(html, start + r'[^>]*>')
        html = html.replace(detail, _fold(title, detail), 1)
    for key in _VIEWS:
        pattern = r'<section\b[^>]*\bid="workspace-' + key + r'"[^>]*>'
        html, n = re.subn(pattern, lambda match: match[0] + _band(key), html, count=1)
        if n != 1:
            raise AssertionError(f"Missing workspace {key}")
    return html


WORKSPACE_JS = r"""
(() => {
  if (typeof MutationObserver !== 'function' || !document.querySelectorAll) return;
  for (const field of document.querySelectorAll('.task-band [data-reading]')) {
    const source = document.getElementById(field.dataset.reading);
    if (!source) continue;
    const sync = () => {
      const text = source.textContent.trim();
      field.textContent = text.length > 34 ? 'See details' : text || '—';
      field.classList.toggle('task-unknown', !text || /unavailable|unknown|waiting|^—|stale/i.test(text));
    };
    new MutationObserver(sync).observe(source, {subtree:true, childList:true, characterData:true});
    sync();
  }
})();
"""

WORKSPACE_CSS = """
.task-band{display:flex;align-items:center;gap:10px 20px;justify-content:space-between;flex-wrap:wrap;
 margin:0 0 14px;padding:12px 16px;border:1px solid #2c455e;border-radius:14px;background:#0c1a2a;color:#eef7ff}
.task-band>div>strong{font-size:1.08rem;letter-spacing:-.025em}
.task-band nav{display:flex;flex-wrap:wrap;gap:8px;min-width:0}
.task-band a{display:flex;align-items:center;gap:9px;min-height:44px;border-radius:9px;
 color:#cce0f5;background:#10253a;padding:7px 13px;border:1px solid #31506c;font-size:.89rem;text-decoration:none}
.task-band a strong{color:#8bf2dc;font-size:.95rem;font-variant-numeric:tabular-nums}
.task-band a strong.task-unknown{color:#c0cdde}
.task-band b{color:#80bddc;margin-left:auto}
.task-band summary,.task-fold>summary{color:#bed1e6;cursor:pointer}
.task-band details{font-size:.82rem;line-height:1.6}
.task-band p{max-width:48ch;margin:4px 0;color:#d8e4f3}
.task-band a:hover,.task-fold>summary:hover{background:#16344b}
.task-band :focus-visible,.task-fold>summary:focus-visible{outline:3px solid #7cead7;outline-offset:2px}
.task-fold{min-width:0;border-block-start:1px solid #284359;grid-column:1/-1;margin:8px 0;overflow-wrap:anywhere}
.task-fold>summary{padding:13px 6px;min-height:46px;font-weight:600;font-size:.95rem}
.task-fold[open]>summary{color:#80f3dc}
#workspace-interfaces .task-fold,#workspace-interfaces #support-apps{margin:12px 20px}
#workspace-analysis .ops-history{min-width:0;overflow-wrap:anywhere}
@media(max-width:680px){
 .task-band{padding:10px;gap:6px}
 .task-band nav{width:100%;gap:5px}
 .task-band nav a{padding:6px 8px;min-width:0;flex:1 1 90px;flex-direction:column;align-items:start;gap:3px;font-size:.8rem;overflow-wrap:anywhere}
 .task-band nav b{display:none}
 .shell #workspace-setup .settings-nav{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:4px;overflow:visible}
 .shell #workspace-setup .settings-nav a{min-width:0;padding:8px 2px;justify-content:center}
 .task-band>div{display:flex;justify-content:space-between;align-items:baseline;flex-wrap:wrap;gap:3px 12px;width:100%}
 .task-band>div>strong{font-size:.95rem}
 .task-band summary{min-height:28px}
 #workspace-interfaces .task-fold,#workspace-interfaces #support-apps{margin:10px}
}
@media print{.task-band{display:none}}
"""
