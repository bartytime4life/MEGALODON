"""Read-only Help view of catalog mappings and the packaged starter only."""

from hashlib import sha256
from html import escape
from importlib.resources import files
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


def _references(root):
    try:
        with root.joinpath("starter.json").open("rb") as stream:
            raw = stream.read(1024 * 1024 + 1)
        with root.joinpath("starter.sha256").open("rb") as stream:
            expected = stream.read(66)
        if len(raw) > 1024 * 1024 or expected.strip() != sha256(raw).hexdigest().encode():
            return None
        pack = json.loads(raw)
        if pack["schema"] != "megalodon-security-starter-v1":
            return None
        source = pack["sources"]["attack"]
        titles = {}
        for row in pack["entries"]:
            if row["source"] != "attack":
                continue
            code, title = row["identifier"], row["title"]
            if (not isinstance(code, str) or code in titles or not isinstance(title, str)
                    or not 1 <= len(title.strip()) <= 200 or row["edition"] != source["edition"]
                    or row["id"] != f"attack@{source['edition']}:{code}"):
                return None
            titles[code] = title
        return titles if titles and len(titles) == source["entries"] else None
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        return None


def matrix_html():
    titles = _references(files("megalodon.reference").joinpath("security-v1"))
    mapped = {code for rule in RULES for code in rule.attack}
    total = "Unknown" if titles is None else f"{len(mapped.intersection(titles))} / {len(mapped)}"
    cards = []
    for rule in RULES:
        if titles is None or not rule.attack:
            state, label = "unknown", "Unverified"
        elif all(code in titles for code in rule.attack):
            state, label = "complete", "Included"
        else:
            state, label = "gap", "Missing reference"
        refs = "".join(
            f"<li><b>{escape(code)}</b> · "
            f"{escape(titles.get(code, 'Absent from starter')) if titles is not None else 'Unverified'}</li>"
            for code in rule.attack
        )
        case = CASES.get(rule.rule_id)
        location = "tests/test_" + case if case else "No case linked"
        cards.append(f"""
        <details data-reference="{state}">
          <summary><strong>{escape(rule.rule_id)}</strong>
            <span>{escape(' · '.join(rule.attack))}</span><em>{label}</em></summary>
          <p>{escape(rule.summary)}</p><ul>{refs}</ul>
          <p><b>Measurement</b> · {escape(rule.unit)}</p>
          <p><b>Other explanations</b> · {escape(rule.lookalikes)}</p>
          <p><b>Synthetic test</b><br><samp>{escape(location)}</samp></p>
        </details>""")
    return f"""
    <section class="dm" aria-labelledby="defense-matrix">
      <p class="eyebrow">MITRE ATT&amp;CK · OFFLINE STARTER</p>
      <h3 id="defense-matrix" tabindex="-1">Defense Matrix</h3>
      <p>Explore {len(RULES)} rules. Each mapping suggests a possible explanation for a finding.
      Counts cover distinct technique IDs in the packaged starter. Your updated library may differ.</p>
      <dl><div><dt>References included</dt><dd>{total}</dd></div>
      <div><dt>Recording status</dt><dd id="dm-recording">Unknown</dd></div>
      <div><dt>Detection validation</dt><dd>Unassessed</dd></div>
      <div><dt>Sensor intake</dt><dd id="dm-intake">Unknown</dd></div></dl>
      <p id="dm-observation" role="status">No HUD observation yet.</p>
      <p>Help pauses HUD updates. Return to the <a href="#ops-lens-title">HUD</a> for a new reading.
      A running capture or recent import cannot establish continuous coverage or validate a rule.</p>
      <p>Open a rule for its measurement, other possible explanations and a synthetic test location.
      Test locations point to repository examples. This view does not run tests or report results.
      Check <a href="#integrations-title">Sensors</a> for collector status.</p>
      <div class="dm-tools" hidden>
        <label>Rule or technique <input id="dm-query" type="search" maxlength="80" placeholder="DNS or T1046"></label>
        <label>Starter references <select id="dm-filter"><option value="">All rules</option>
          <option value="complete">Included</option><option value="gap">Missing reference</option>
          <option value="unknown">Unverified</option></select></label>
        <output id="dm-count" aria-live="polite"></output>
      </div>
      <div class="dm-grid">{''.join(cards)}</div>
    </section>"""


MATRIX_CSS = """
.help-guide>.dm{grid-column:1/-1;min-width:0;border-top:2px solid #59c4b3;padding-top:22px}
.dm p,.dm li{line-height:1.55;overflow-wrap:anywhere}
.dm dl,.dm-grid{display:grid;gap:10px;grid-template-columns:repeat(auto-fit,minmax(min(100%,245px),1fr))}
.dm dl>div,.dm-grid details{background:#0c2230;border:1px solid #375866;border-radius:8px;padding:14px;min-width:0;margin:0}
.dm samp{white-space:normal;overflow-wrap:anywhere;font-size:.86rem;color:#bed2db}
.dm dt,.dm summary span,.dm output{color:#bed2db;font-size:.88rem}
.dm dd{margin:6px 0 0;font-weight:600}.dm dl>div:first-child dd{color:#78e6d2}
.dm-grid{align-items:start;padding:4px}
.dm-grid summary{cursor:pointer;overflow-wrap:anywhere}
.dm summary span,.dm summary em{display:block;margin-top:7px}
.dm summary em{font-size:.86rem;font-style:normal;color:#c8d8e3}
.dm [data-reference=gap] em{color:#ffcf89}.dm [data-reference=complete] em{color:#78e6d2}
.dm-tools:not([hidden]){display:flex;gap:16px;align-items:end;flex-wrap:wrap;margin:16px 4px}
.dm-tools label{display:grid;gap:6px;min-width:0;flex:1 1 185px}
.dm-tools :is(input,select){width:100%;min-width:0;min-height:44px}
.dm-tools output{padding-block:12px}.dm [hidden]{display:none!important}
.dm :focus-visible{outline:2px solid #8debdc;outline-offset:2px}
"""

MATRIX_JS = """
;(()=>{
  const query=document.getElementById('dm-query');
  if(!query?.closest?.('.dm'))return;
  const root=query.closest('.dm'), filter=root.querySelector('#dm-filter');
  const cards=[...root.querySelectorAll('details[data-reference]')];
  function update(){
    const term=query.value.trim().toLowerCase();
    let count=0;
    for(const card of cards){
      const match=card.querySelector('summary').textContent.toLowerCase().includes(term)
        || card.querySelector('ul').textContent.toLowerCase().includes(term);
      card.hidden=!match || (filter.value!=='' && card.dataset.reference!==filter.value);
      if(!card.hidden)count++;
    }
    root.querySelector('output').textContent=count+' of '+cards.length+' rules';
  }
  query.addEventListener('input',update);
  filter.addEventListener('change',update);
  root.querySelector('.dm-tools').hidden=false;
  update();
})();
"""
