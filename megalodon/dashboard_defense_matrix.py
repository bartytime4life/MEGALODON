"""Read-only Help view of catalog mappings and the packaged starter only."""

from hashlib import sha256
from html import escape
from importlib.resources import files
import json

from .accuracy_receipt import _wilson95
from .attack_stage import NOT_PLACED, STAGE_OF
from .rule_catalog import PLAIN_WORDS, RULED_OUT_BY, RULES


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
    "OAST_CALLBACK": "oast_callback.py::test_a_lookup_under_a_public_oast_server_is_a_callback",
    "SEQUENTIAL_SCAN": "slow_attacks.py::test_a_paced_scan_of_refused_ports_is_a_sequential_scan",
    "SLOW_EXFILTRATION": "slow_attacks.py::test_a_steady_upload_under_the_window_rule_adds_up",
    "DNS_TUNNEL_VOLUME": "slow_attacks.py::test_a_slow_dns_tunnel_adds_up_what_its_names_carry",
    "LATERAL_NEW_EDGE": "lateral_edge.py::test_a_first_admin_connection_after_learning_is_reported",
    "DIRECT_IP_CONNECT": "direct_ip.py::test_a_connection_to_an_address_no_answer_named_is_reported",
    "LOOKALIKE_DOMAIN": "lookalike_domain.py::test_a_lookup_of_a_look_alike_domain_is_reported",
    "SLOW_BRUTE_FORCE": "slow_brute_force.py::test_one_guess_a_minute_adds_up_to_a_slow_brute_force",
    "DISTRIBUTED_SYN_FLOOD": "shared_network_attacks.py::test_forged_requests_from_many_addresses_are_one_flood",
    "UDP_REFLECTION": "shared_network_attacks.py::test_large_answers_nobody_asked_for_are_a_reflection",
    "UDP_FLOOD": "shared_network_attacks.py::test_a_udp_flood_from_many_addresses",
    "SHARED_PORT_SCAN": "shared_network_attacks.py::test_many_addresses_trying_a_few_ports_each_are_one_scan",
    "DISTRIBUTED_BRUTE_FORCE": "shared_network_attacks.py::test_one_sign_in_service_opened_from_many_networks",
    "ICMP_TUNNEL": "shared_network_attacks.py::test_large_pings_for_minutes_can_carry_data",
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


def _full_title(code):
    """A technique the starter has no text for, titled from the full ATT&CK table."""
    try:
        from .attack_table import AttackTableError, title
        name = title(code)
    except AttackTableError:
        name = None
    return f"{name} (name only; no starter text)" if name else "Absent from starter"


ARCHIVE_REVISION = "ce24df0c1cf34d2f32bbb135dc692bbbafc73752"
ARCHIVE_SHA256 = "e126204ed9a73d06579d15ec634458713b6f9afd31678b0fae3c4f4ba86d4645"


def _archive_available():
    """Only show the exact historical receipt for the same set of examples."""
    try:
        from .matrix_archive import LEDGER
    except ImportError:
        return False
    if (type(LEDGER) is not bytes or len(LEDGER) > 65536
            or sha256(LEDGER).hexdigest() != ARCHIVE_SHA256
            or set(CASES) != {rule.rule_id for rule in RULES}
            or len(set(CASES.values())) != len(RULES)):
        return False
    # Byte equality rejects additional claims, duplicate keys and changed cases.
    expected = dict(
        schema="megalodon-matrix-synthetic-v1", revision=ARCHIVE_REVISION,
        scope="synthetic examples only", independent_review="unassessed",
        all_examples_passed=True,
        rows=[dict(rule=key, case="tests/test_" + case, result="passed")
              for key, case in sorted(CASES.items())],
    )
    return LEDGER == (json.dumps(expected, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


# Replay tests verify these saved counts and digests.
ACCURACY_MANIFEST = "a338f81db4c972f64ef368625c0c58d98e32570501841b475de2d9c3d6e638f1"
ACCURACY_RESULTS = "90223c821d8d1f70777147829d53f7a16713f8978f3ce4fb19f162916e926e23"
# TP, FP, FN, TN, indeterminate, unlabelled, negatives with no row the rule examines
ACCURACY_COUNTS = {
    "SYN_FLOOD": (1, 1, 2, 13, 1, 0, 5),
    "PORT_SCAN": (3, 1, 2, 11, 0, 1, 5),
    "DNS_TUNNELING": (1, 1, 1, 14, 1, 0, 12),
}
# Cases, rows read, rows replayed, admission refusals, cases with refusals, detector refusals
ACCURACY_LOSS = (18, 1702, 1699, 3, 1, 0)


def _plural(count, word, plural=None):
    return f"{count:,} {word if count == 1 else plural or word + 's'}"


def _accuracy_rate(label, numerator, denominator):
    if not denominator:
        return f"<li>{label} <span>{numerator}/0 · <b>Undefined</b></span></li>"
    low, high = _wilson95(numerator, denominator)
    return (f"<li>{label} <span>{numerator}/{denominator} · <b>{100 * numerator / denominator:.0f}%</b>"
            f" <small>({100 * low:.0f}–{100 * high:.0f}%)</small></span></li>")


def _accuracy_profile(manifest):
    try:
        profile = json.loads(manifest)["detector_profile"]
        return (f"{profile['syn_flood_threshold']} SYN in {profile['syn_flood_window_seconds']} s, "
                f"{profile['port_scan_distinct_ports']} ports in {profile['port_scan_window_seconds']} s, "
                f"DNS query {profile['dns_query_length']} characters")
    except (ValueError, KeyError, TypeError):
        return None


def _accuracy_panel():
    unavailable = '<p class="dm-accuracy">Synthetic accuracy snapshot unavailable for this corpus.</p>'
    try:
        root = files("megalodon.reference").joinpath("labelled-v1")
        with root.joinpath("manifest.json").open("rb") as stream:
            manifest = stream.read(65537)
    except OSError:
        return unavailable
    profile = _accuracy_profile(manifest)
    if sha256(manifest).hexdigest() != ACCURACY_MANIFEST or profile is None:
        return unavailable

    cards = []
    for rule, (tp, fp, fn, tn, indeterminate, unlabelled, unexamined) in ACCURACY_COUNTS.items():
        cards.append(f"""
<section>
  <h5>{escape(rule)}</h5>
  <ul>
    {_accuracy_rate("Precision", tp, tp + fp)}
    {_accuracy_rate("Recall", tp, tp + fn)}
    {_accuracy_rate("False-positive rate", fp, fp + tn)}
    {_accuracy_rate("False-positive rate, relevant traffic", fp, fp + tn - unexamined)}
  </ul>
  <p><b>{tp + fp + fn + tn} scored</b> · {_plural(tp, "true positive")} · {_plural(tn, "true negative")}</p>
  <p class="dm-errors">{_plural(fp, "false alarm")} · {_plural(fn, "miss", "misses")}</p>
  <p>Excluded · {indeterminate} indeterminate · {unlabelled} unlabelled</p>
</section>""")
    cases, read, replayed, refused, refused_cases, detector = ACCURACY_LOSS
    return f"""
<section class="dm-accuracy" aria-labelledby="dm-accuracy-heading">
  <h4 id="dm-accuracy-heading">Synthetic accuracy · 3 core rules</h4>
  <p>{cases} synthetic edge cases, labelled by their author rather than independently, scored once per rule. A 28-case threshold sweep in the lab scenarios guide gives different rates. Other rules are unscored. Results cannot predict performance on your network.</p>
  <p>Measured at the default settings: {escape(profile)}. If you changed these thresholds, the results do not describe your settings.</p>
  <div class="dm-scores">{''.join(cards)}</div>
  <p>Precision is the share of alerts that were correct. Recall is the share of positives flagged. The false-positive rate is the share of negatives flagged. The relevant-traffic rate leaves out negative cases holding no traffic the rule examines, which could never raise a false alarm. The range after each rate is its 95% interval. With so few cases the ranges are wide and overlap, so the rules cannot be ranked against each other.</p>
  <p>{replayed:,} of {read:,} rows replayed. Admission refused {_plural(refused, "row")} in {_plural(refused_cases, "case")}.
  The detector refused {_plural(detector, "row")}. Capture loss was not recorded.</p>
  <details><summary>Snapshot source · synthetic-labelled-v1</summary>
    <p>Saved benchmark counts, separate from examples and ledgers. The HUD checks the manifest without replaying data.</p>
    <p>Manifest SHA-256<br><samp>{ACCURACY_MANIFEST}</samp></p>
    <p>Results SHA-256<br><samp>{ACCURACY_RESULTS}</samp></p>
  </details>
</section>"""


def _stage(rule):
    stage = STAGE_OF.get(rule, NOT_PLACED)
    return "Fits no single stage" if stage == NOT_PLACED else stage.capitalize()


def matrix_html():
    titles = _references(files("megalodon.reference").joinpath("security-v1"))
    mapped = {code for rule in RULES for code in rule.attack}
    total = "Unknown" if titles is None else f"{len(mapped.intersection(titles))} / {len(mapped)}"
    archived = _archive_available()
    history = (f"Archived run · {len(CASES)} of {len(CASES)} synthetic examples passed"
               if archived else "Archived synthetic results unavailable")
    source = (f"<p>Tested commit <samp>{ARCHIVE_REVISION}</samp><br>"
              f"Ledger SHA-256 <samp>{ARCHIVE_SHA256}</samp></p>" if archived else "")
    example = (f"<p>Archived example passed at <b>{ARCHIVE_REVISION[:12]}</b></p>"
               if archived else "")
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
            f"{escape(titles.get(code, _full_title(code))) if titles is not None else 'Unverified'}</li>"
            for code in rule.attack
        )
        case = CASES.get(rule.rule_id)
        location = "tests/test_" + case if case else "No case linked"
        cards.append(f"""
        <details data-reference="{state}">
          <summary><strong>{escape(rule.rule_id)}</strong>
            <span>{escape(' · '.join(rule.attack))}</span><em>{label}</em>
            <span class="dm-result" hidden></span></summary>
          <p><b>In plain words</b> · {escape(PLAIN_WORDS[rule.rule_id][0])}
            First step: {escape(PLAIN_WORDS[rule.rule_id][1])}</p>
          <p>{escape(rule.summary)}</p><ul>{refs}</ul>
          <p><b>Stage of an attack</b> · {escape(_stage(rule.rule_id))}</p>
          <p><b>Measurement</b> · {escape(rule.unit)}</p>
          <p><b>Other explanations</b> · {escape(rule.lookalikes)}</p>
          <p><b>What would prove it wrong</b> · {escape(RULED_OUT_BY[rule.rule_id])}</p>
          <p><b>Synthetic test</b><br><samp>{escape(location)}</samp></p>
          {example}
        </details>""")
    return f"""
    <section class="dm" aria-labelledby="defense-matrix">
      <p class="eyebrow">MITRE ATT&amp;CK · OFFLINE STARTER</p>
      <h3 id="defense-matrix" tabindex="-1">Defense Matrix</h3>
      <p>Explore {len(RULES)} rules. Each mapping suggests a possible explanation for a finding.
      Counts cover distinct technique IDs in the packaged starter. Your updated library may differ.</p>
      <p>To see what watches each stage of an attack on this machine, and what is off, run
      <samp>megalodon defense status</samp>.</p>
      <dl><div><dt>References included</dt><dd>{total}</dd></div>
      <div><dt>Recording status</dt><dd id="dm-recording">Unknown</dd></div>
      <div><dt>Detection validation</dt><dd>Unassessed</dd></div>
      <div><dt>Sensor intake</dt><dd id="dm-intake">Unknown</dd></div></dl>
      <p id="dm-observation" role="status">No HUD observation yet.</p>
      <p>Help pauses HUD updates. Return to the <a href="#ops-lens-title">HUD</a> for a new reading.
      A running capture or recent import cannot establish continuous coverage or validate a rule.</p>
      {_accuracy_panel()}
      <p>Open a rule for its measurement, other possible explanations and a synthetic test location.
      This view never runs tests.
      Check <a href="#integrations-title">Sensors</a> for collector status.</p>
      <details class="dm-history">
        <summary>{history}</summary>
        <p>Historical evidence only. This unsigned record cannot verify this installation,
        real-world accuracy or independent review.</p>
        {source}
      </details>
      <details class="dm-ledger" hidden>
        <summary>Compare a synthetic test ledger</summary>
        <p>Use the full commit and SHA-256 from a trusted review. Paste only the original
        one-line JSON from matrix_ledger.py. Closing this panel clears the comparison.</p>
        <p>Matching your inputs does not verify this installation, independent review or detection accuracy.</p>
        <label>Expected commit<input id="dm-revision" autocomplete="off" spellcheck="false" maxlength="41"></label>
        <label>Expected ledger SHA-256<input id="dm-digest" autocomplete="off" spellcheck="false" maxlength="65"></label>
        <label>Synthetic ledger JSON<textarea id="dm-ledger" autocomplete="off" spellcheck="false"
          rows="3" maxlength="65537"></textarea></label>
        <p id="dm-verdict" role="status">No evidence supplied.</p>
      </details>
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
.dm dl,.dm-grid,.dm-scores{display:grid;gap:10px;grid-template-columns:repeat(auto-fit,minmax(min(100%,245px),1fr))}
.dm dl>div,.dm-grid details,.dm-scores section{background:#0c2230;border:1px solid #375866;border-radius:8px;padding:14px;min-width:0;margin:0}
.dm samp{white-space:normal;overflow-wrap:anywhere;font-size:.86rem;color:#bed2db}
.dm dt,.dm summary span,.dm output{color:#bed2db;font-size:.88rem}
.dm dd{margin:6px 0 0;font-weight:600}.dm dl>div:first-child dd{color:#78e6d2}
.dm-accuracy{margin:20px 0;border-block:1px solid #375866;padding:14px 0;min-width:0}
.dm-accuracy h4,.dm-scores h5{margin:0;font-size:1rem;overflow-wrap:anywhere}
.dm-scores section{border-top:3px solid #78e6d2}
.dm-scores ul{list-style:none;padding:0;margin:12px 0;font-variant-numeric:tabular-nums}
.dm-scores li{display:flex;justify-content:space-between;flex-wrap:wrap;gap:4px;border-top:1px solid #375866;padding:6px 0}
.dm-scores p{font-size:.88rem;margin:6px 0}.dm-scores small{color:#bed2db;font-size:.82rem}.dm-scores .dm-errors{color:#ffcf89;font-weight:600}
.dm-grid{align-items:start;padding:4px}
.dm summary{cursor:pointer;overflow-wrap:anywhere}
.dm summary span,.dm summary em{display:block;margin-top:7px}
.dm summary em{font-size:.86rem;font-style:normal;color:#c8d8e3}
.dm [data-reference=gap] em{color:#ffcf89}.dm [data-reference=complete] em{color:#78e6d2}
.dm-tools:not([hidden]){display:flex;gap:16px;align-items:end;flex-wrap:wrap;margin:16px 4px}
.dm-tools label{display:grid;gap:6px;min-width:0;flex:1 1 185px}
.dm-tools :is(input,select){width:100%;min-width:0;min-height:44px}
.dm-tools output{padding-block:12px}.dm [hidden]{display:none!important}
.dm-history,.dm-ledger{border:1px solid #375866;border-radius:8px;padding:14px;margin:16px 0}
.dm-history summary,.dm-ledger summary{cursor:pointer;font-weight:600}
.dm-ledger label{display:grid;gap:6px;margin-top:12px;min-width:0}
.dm-ledger :is(input,textarea){box-sizing:border-box;width:100%;min-width:0;font:inherit;color:inherit;background:#091b25;border:1px solid #557581;padding:10px}
.dm summary .dm-result{font-weight:600;color:#ffcf89}
.dm summary .dm-result[data-outcome=passed]{color:#78e6d2}
.dm summary .dm-result[data-outcome=failed]{color:#ff99ab}
.dm :focus-visible{outline:2px solid #8debdc;outline-offset:2px}
"""

MATRIX_JS = r"""
;(()=>{
  const query=document.getElementById('dm-query');
  if(!query?.closest?.('.dm'))return;
  const root=query.closest('.dm'), filter=root.querySelector('#dm-filter');
  const cards=[...root.querySelectorAll('details[data-reference]')];
  const panel=root.querySelector('.dm-ledger');
  const revision=root.querySelector('#dm-revision'), digest=root.querySelector('#dm-digest');
  const ledger=root.querySelector('#dm-ledger'), verdict=root.querySelector('#dm-verdict');
  const fields=[revision,digest,ledger];
  const labels={passed:'Passed',failed:'Failed',missing:'Missing',incomplete:'Incomplete',
    'skipped-or-xmarked':'Skipped or marked xfail'};
  const cases=cards.map(card=>({
    rule:card.querySelector('strong').textContent,
    path:card.querySelector('samp').textContent,
    badge:card.querySelector('.dm-result')
  })).sort((a,b)=>a.rule<b.rule?-1:a.rule>b.rule?1:0);
  let generation=0;
  function reset(message){
    generation++;
    verdict.textContent=message;
    for(const {badge} of cases){
      badge.hidden=true;
      badge.textContent='';
      delete badge.dataset.outcome;
    }
  }
  function clearLedger(){
    for(const field of fields)field.value='';
    reset('No evidence supplied.');
  }
  async function compare(){
    reset('Enter a full commit, digest and ledger.');
    const ticket=generation, expected=revision.value, hash=digest.value, input=ledger.value;
    if(!panel.open||!input||!/^[a-f0-9]{40}$/.test(expected)||!/^[a-f0-9]{64}$/.test(hash))return;
    const raw=input.endsWith('\n')?input:input+'\n';
    if(raw.length>65536){verdict.textContent='Ledger exceeds 64 KiB.';return;}
    try{
      const value=JSON.parse(raw);
      if(typeof value.all_examples_passed!=='boolean'||typeof value.revision!=='string'||
         !/^[a-f0-9]{40}$/.test(value.revision)||!Array.isArray(value.rows)||
         value.rows.length!==cases.length)throw Error();
      const rows=cases.map(({rule,path},i)=>{
        const result=value.rows[i].result;
        if(typeof result!=='string'||!Object.hasOwn(labels,result))throw Error();
        return {case:path,result,rule};
      });
      const passed=rows.filter(row=>row.result==='passed').length;
      // Rebuild the producer's canonical ASCII format to reject extra keys,
      // duplicate fields, wrong case links and claims of independent review.
      const canonical=JSON.stringify({all_examples_passed:value.all_examples_passed,
        independent_review:'unassessed',revision:value.revision,rows,
        schema:'megalodon-matrix-synthetic-v1',scope:'synthetic examples only'})+'\n';
      if(raw!==canonical||(value.all_examples_passed&&passed!==rows.length))throw Error();
      if(value.revision!==expected){verdict.textContent='Stale for the expected commit.';return;}
      if(!globalThis.crypto?.subtle){verdict.textContent='Digest check unavailable.';return;}
      const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(raw));
      if(ticket!==generation||!panel.open||revision.value!==expected||digest.value!==hash||ledger.value!==input)return;
      const actual=Array.from(new Uint8Array(bytes),n=>n.toString(16).padStart(2,'0')).join('');
      if(actual!==hash){verdict.textContent='Digest mismatch. Results hidden.';return;}
      verdict.textContent='Inputs match · '+passed+' of '+rows.length+' examples reported passing. '+
        (value.all_examples_passed?'Unsigned synthetic results.':'Run did not qualify.');
      rows.forEach(({result},i)=>{
        const badge=cases[i].badge;
        badge.dataset.outcome=result;
        badge.textContent='Synthetic · '+labels[result]+(value.all_examples_passed?'':' · Run unqualified');
        badge.hidden=false;
      });
    }catch{
      if(ticket===generation)reset('Cannot verify this ledger. Use the original JSON for these rules.');
    }
  }
  for(const field of fields)field.addEventListener('input',compare);
  panel.addEventListener('toggle',()=>{if(!panel.open)clearLedger();});
  window.addEventListener('pagehide',clearLedger);
  clearLedger();
  panel.hidden=false;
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
