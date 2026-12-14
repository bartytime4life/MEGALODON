"""Read-only guide to the closed rule catalog. No probes or test execution."""

from html import escape
import json

from .rule_catalog import RULES

# Repository locations only. These do not carry results or grant runtime authority.
CASES = {
    "SYN_FLOOD": "detector.py::DetectorTests::test_syn_flood_emits_at_threshold",
    "PORT_SCAN": "detector.py::DetectorTests::test_port_scan_counts_distinct_ports",
    "DNS_TUNNELING": "detector.py::DetectorTests::test_long_dns_query_is_critical",
    "BRUTE_FORCE": "threat_detector.py::test_brute_force_threshold_window_and_cooldown",
    "HOST_SWEEP": "threat_detector.py::test_host_sweep_counts_distinct_internal_hosts",
    "DATA_EXFILTRATION": "threat_detector.py::test_exfiltration_sums_outbound_bytes_to_one_public_address",
    "BEACONING": "threat_detector.py::test_beaconing_detects_regular_connection_starts",
    "DECOY_TOUCH": "threat_detector.py::test_decoy_address_and_port_are_high_confidence_tripwires",
    "IOC_MATCH": "threat_detector.py::test_ioc_match_on_either_direction_with_cooldown",
    "DGA_DOMAIN": "dns_detection.py::test_generated_names_raise_dga_once_per_registrable_domain",
    "DNS_TUNNEL_CHURN": "dns_detection.py::test_subdomain_churn_detects_a_dns_tunnel",
    "TLS_WITHOUT_SNI": "tls_fingerprints.py::test_tls_without_sni_targets_the_bare_public_server",
    "ARP_SPOOFING": "lan_integrity.py::test_rebinding_a_recent_address_is_arp_spoofing",
    "ROGUE_DHCP": "lan_integrity.py::test_learned_mode_flags_a_second_server",
    "NDP_SPOOFING": "ipv6_integrity.py::test_a_rebound_neighbour_advertisement_is_ndp_spoofing",
    "ROGUE_IPV6_ROUTER": "ipv6_integrity.py::test_learned_mode_flags_a_second_router",
    "DNS_BYPASS": "dns_bypass.py::test_plain_dns_to_a_public_resolver_is_a_bypass",
    "SLOW_SCAN": "slow_scan.py::test_finding_says_how_many_ports_over_how_long",
}

TECHNIQUES = frozenset(t for rule in RULES for t in rule.attack)
_MARKER = b"const matrixStarter = null;"


def bind_starter(javascript: bytes, seed: dict) -> bytes:
    """Use only catalog IDs from the already digest-checked starter, never active search data."""
    if not isinstance(seed, dict):
        return javascript
    entries = seed.get("entries")
    if (seed.get("schema") != "megalodon-security-starter-v1" or not isinstance(entries, list)
            or not all(isinstance(item, dict) and isinstance(item.get("identifier"), str)
                       and isinstance(item.get("source"), str) for item in entries)):
        return javascript
    available = TECHNIQUES.intersection(item["identifier"] for item in entries if item["source"] == "attack")
    ids = json.dumps(sorted(available)).encode("ascii")
    before, marker, after = javascript.rpartition(_MARKER)
    if not marker:
        return javascript
    return before + b"const matrixStarter = " + ids + b";" + after


def _row(rule):
    refs = "".join(f'<span data-technique="{escape(t)}">{escape(t)}</span>' for t in rule.attack)
    case = CASES.get(rule.rule_id)
    location = "tests/test_" + case if case else "No case linked"
    return f"""
    <details class="matrix-rule" data-rule="{escape(rule.rule_id)}">
      <summary><strong>{escape(rule.rule_id)}</strong><span class="matrix-refs">{refs}</span>
        <span class="matrix-count">Unknown</span></summary>
      <div class="matrix-detail">
        <p><b>Measurement</b> · {escape(rule.unit)} · {escape(rule.layer)}</p>
        <p>{escape(rule.summary)} {escape(rule.lookalikes)}</p>
        <p><b>Synthetic test</b> · <samp>{escape(location)}</samp></p>
      </div>
    </details>"""


MATRIX_HTML = f"""
<section class="defense-matrix" aria-labelledby="defense-matrix-title">
  <p class="eyebrow">MITRE ATT&amp;CK · RULE CATALOG</p>
  <h3 id="defense-matrix-title" tabindex="-1" data-matrix="v1">Defense Matrix</h3>
  <p>Open a rule to see what it measures, what else could explain a finding and where to find its test.</p>
  <div class="matrix-facts">
    <div>Starter references<strong id="matrix-total">Unknown</strong>Distinct mapped IDs in the bundled pack. Your active index may differ.</div>
    <div>Telemetry<strong>Readiness unknown</strong>Check the required fields against your <a href="#integrations-title">sensor data</a>.</div>
    <div>Synthetic tests<strong>{sum(r.rule_id in CASES for r in RULES)} of {len(RULES)} rules linked</strong>Test results are unavailable here.</div>
    <div>Local tools<strong id="matrix-tools">Status unknown</strong>Tool presence cannot confirm a running rule. <a href="#room-findings-title">Review findings</a>.</div>
  </div>
  <div class="matrix-controls">
    <label>Find a rule or technique<input id="matrix-query" type="search" maxlength="64" autocomplete="off" placeholder="Try DNS or T1046"></label>
    <label>Starter references<select id="matrix-filter">
      <option value="all">All rules</option><option value="complete">All IDs present</option>
      <option value="gap">Missing one or more IDs</option><option value="unknown">Unknown</option>
    </select></label>
  </div>
  <p id="matrix-results" role="status"></p>
  <div class="matrix-list">{''.join(_row(rule) for rule in RULES)}</div>
</section>
"""

MATRIX_CSS = """
.help-guide>.defense-matrix{grid-column:1/-1;min-width:0;overflow-wrap:anywhere;border-top:2px solid #56c5ba;padding-top:20px}
.defense-matrix h3{font-size:1.45rem;margin-bottom:6px}
.matrix-facts,.matrix-controls{display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(min(100%,215px),1fr));margin-top:18px}
.matrix-facts>div{background:#0c2532;padding:14px;border-radius:8px;color:#c0d6df;font-size:.9rem;line-height:1.55}
.matrix-facts strong{display:block;color:#8ce9da;font-size:1.07rem;margin:4px 0}
.matrix-controls :is(input,select){display:block;width:100%;min-height:44px;margin-top:6px;box-sizing:border-box}
.matrix-list{max-height:32rem;max-height:min(65vh,32rem);overflow:auto;scroll-padding:5px}
.matrix-list>.matrix-rule{border:0;border-bottom:1px solid #375565;margin:0;padding:0}
.matrix-rule summary{display:grid;grid-template-columns:1em minmax(0,1.25fr) 1fr 9em;align-items:center;gap:10px;padding:14px 10px;cursor:pointer}
.matrix-rule summary::before{content:"+";color:#8ce9da}
.matrix-rule[open] summary::before{content:"−"}
.matrix-rule[open],.matrix-rule summary:hover{background:#102b38}
.matrix-rule summary:focus-visible{outline:3px solid #a6f4df;outline-offset:-3px}
.matrix-refs{display:flex;gap:6px;flex-wrap:wrap}
.matrix-refs span{font: .9rem monospace;color:#d2e3ef;border:1px solid #496171;border-radius:5px;padding:4px 6px}
.matrix-refs [data-present="yes"]{color:#8ce9da;border-color:#387e79}
.matrix-refs [data-present="no"],.matrix-rule[data-state="gap"] .matrix-count{color:#ffd191}
.matrix-count{text-align:right}
.matrix-detail{padding:0 18px 12px;line-height:1.55}
.matrix-detail samp{white-space:normal;overflow-wrap:anywhere}
@media(max-width:760px){
 .matrix-rule summary{grid-template-columns:1em minmax(0,1fr);gap:7px}
 .matrix-refs,.matrix-count{grid-column:2;text-align:left}
}
"""

MATRIX_JS = r"""
(() => {
  if (document.getElementById('defense-matrix-title')?.getAttribute?.('data-matrix') !== 'v1') return;
  const matrixStarter = null;
  const query = document.getElementById('matrix-query'), filter = document.getElementById('matrix-filter');
  const rows = [...document.querySelectorAll('.defense-matrix .matrix-rule')];
  const mapped = new Set();
  for (const row of rows) {
    const refs = [...row.querySelectorAll('[data-technique]')];
    let count = 0;
    for (const ref of refs) {
      const id = ref.dataset.technique;
      mapped.add(id);
      if (matrixStarter === null) continue;
      const present = matrixStarter.includes(id);
      ref.dataset.present = present ? 'yes' : 'no';
      if (present) count++;
      else ref.textContent = id + ' · missing';
    }
    row.dataset.state = matrixStarter === null ? 'unknown' : count === refs.length ? 'complete' : 'gap';
    if (matrixStarter !== null) row.querySelector('.matrix-count').textContent = count + ' of ' + refs.length + ' present';
  }
  if (matrixStarter !== null) document.getElementById('matrix-total').textContent = matrixStarter.length + ' of ' + mapped.size + ' IDs';
  function applyFilter() {
    const term = query.value.trim().toUpperCase().replace(/\s+/g, '_');
    let visible = 0;
    for (const row of rows) {
      const matches = row.dataset.rule.includes(term) ||
        [...row.querySelectorAll('[data-technique]')].some(ref => ref.dataset.technique.includes(term));
      row.hidden = !matches || (filter.value !== 'all' && filter.value !== row.dataset.state);
      if (!row.hidden) visible++;
    }
    document.getElementById('matrix-results').textContent = visible ?
      visible + ' of ' + rows.length + ' rules · Counts show reference availability only.' :
      'No matching rules. Clear the search or choose All rules.';
    document.querySelector('.matrix-list').scrollTop = 0;
  }
  query.addEventListener('input', applyFilter);
  filter.addEventListener('change', applyFilter);
  applyFilter();
})();
"""
