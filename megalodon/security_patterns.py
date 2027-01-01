"""Source-separated, review-only pattern checks over committed evidence.

No observations imply complete visibility or AI attribution. Thresholds and
workflow permissions are code, never values supplied by a reference update.
"""
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from fractions import Fraction
import hashlib
import ipaddress
import json
import math

from .evidence_storage import epoch, utc
from .models import PacketEvent
from .offline.analysis import candidates as offline_candidates
from .offline.common import Batch, OfflineError
from .validation import safe_text

MAX_GROUPS = 128
MAX_RECORDS = 20000
MAX_GROUP_RECORDS = 2048
MIN_SAMPLES = 24
SHARE_SHIFT_POINTS = 20
# A share shift must also pass a two-sided score (Wilson) test against the
# learned share: (n - N*p)^2 > z^2 * N*p*(1-p), z^2 = 10.83 (z = 3.29, p ~ 0.001).
# From about 68 records up, a 20-point shift always passes; below, it must.
SHIFT_Z_SQUARED = Fraction(1083, 100)
# Each share test alone allows about 1 false shift in 1,000. An hour can run hundreds (every device and every
# label), so the shifts that pass are also held to the Benjamini-Hochberg false discovery rate across all of that
# hour's share tests (J. R. Stat. Soc. B 57, 1995): sorted p-values, the k-th smallest must be <= k * q / m. This
# only ever removes shifts, and changes nothing while an hour runs 50 tests or fewer.
SHIFT_FDR = 0.05
# NEW_DESTINATION_PORT: Good-Turing for hours. Hold one learned hour out and count the ports no other hour had;
# over all T hours that is Q1 (ports seen in exactly one hour), so Q1 / T estimates how many never-seen ports an
# ordinary new hour brings. A group whose learned hours keep bringing new ports (more than this per hour) is in
# ordinary turnover, so a new port there is not reported; the hour's gaps say how many were left out.
NEW_PORT_TURNOVER = Fraction(1, 20)
# VOLUME_SPIKE: more records than every learned hour, and this many times the median one.
VOLUME_SPIKE_RATIO = 3
# VOLUME_DROP: additive Holt-Winters (Winters, Management Science 6, 1960) over the learned week of hours with a
# 24-hour season. Fixed smoothing, no fitting. An hour is a drop when it is below the forecast by more than
# VOLUME_DROP_SCALES robust residual scales (1.4826 x median absolute one-step error) and at most a third of it.
# Needs three learned days (72 hours), a forecast of at least VOLUME_DROP_MIN_FORECAST records and 48 residuals.
HW_ALPHA, HW_BETA, HW_GAMMA, HW_SEASON = 0.2, 0.01, 0.3, 24
VOLUME_DROP_SAMPLES = 72
VOLUME_DROP_SCALES = 4
VOLUME_DROP_MIN_FORECAST = 30
# VOLUME_SHIFT: Bayesian online changepoint detection (Adams and MacKay, arXiv:0710.3742, 2007) over the learned
# week. Each hour becomes log((count + 1) / (median count at that hour of the day + 1)), so the daily cycle is taken
# out; a Normal-Gamma model gives Student-t predictions, with a changepoint hazard of one a week. A shift is reported
# the first hour that the most probable run started 6 to 48 learned hours ago, the posterior puts at least 90% on
# such a run, and the run's mean is at least 1.75 times (or at most 1/1.75 of) the hours before it. On simulated
# seasonal traffic this reported about once in 1,200 device-hours with no shift.
CP_HAZARD = 1 / 168
CP_PRIOR = (0.0, 1.0, 2.0, 0.09)   # mean, kappa, alpha, beta: log-ratio prior sd about 0.3
VOLUME_SHIFT_SAMPLES = 72
VOLUME_SHIFT_RUN = (6, 48)
VOLUME_SHIFT_MASS = 0.9
VOLUME_SHIFT_RATIO = 1.75
# DESTINATION_DRIFT: each learned hour keeps a bottom-k sketch of its peers: the PEER_SKETCH smallest 32-bit keyed
# hashes of the addresses it reached (Broder 1997 MinHash; Bar-Yossef et al. 2002 k-minimum values). The week's
# sketch is the bottom-k of the hours' sketches, and its k-th value t estimates the week's distinct peers as
# (k - 1) * 2^32 / t. This hour's peers with a hash at or under t are a uniform sample of them; the share of that
# sample missing from the week's sketch estimates the share of this hour's peers the week never reached. An hour is
# reported when that share is at least DRIFT_SHARE, above every learned hour's own share against the hours before
# it, from at least DRIFT_SAMPLES sampled peers. Needs 72 learned hours with sketches and 24 comparable ones.
PEER_SKETCH = 256
DRIFT_SAMPLES = 8
DRIFT_SHARE = 0.5
DRIFT_MIN_PEERS = 20
DRIFT_HOURS = 72
DRIFT_P = 1e-4
DRIFT_CHURN_FLOOR = 0.02
MAX_DEPENDENCIES = 256
FLOW_IDENTITY_INVALID_GAP = 'Invalid connection identities or tuples were excluded; this hour cannot train baselines.'
FLOW_IDENTITY_CONFLICT_GAP = 'Conflicting connection identities were excluded; this hour cannot train baselines.'
REFERENCE_LINKS = {
    'PORT_SCAN': [('attack','T1046')],
    'HOST_FANOUT': [('attack','T1046')],
    'SYN_FLOOD': [('attack','T1498')],
    'DNS_TUNNELING': [('attack','T1071.004')],
    'BRUTE_FORCE': [('attack','T1110')],
    'SLOW_BRUTE_FORCE': [('attack','T1110')],
    'HOST_SWEEP': [('attack','T1018'),('attack','T1046')],
    'DATA_EXFILTRATION': [('attack','T1041'),('attack','T1048')],
    'BEACONING': [('attack','T1071'),('attack','T1573')],
    'IOC_MATCH': [('d3fend','NetworkTrafficAnalysis')],
    'DECOY_TOUCH': [('attack','T1046'),('attack','T1018'),('d3fend','DecoyNetworkResource')],
    'DGA_DOMAIN': [('attack','T1568.002')],
    'DNS_TUNNEL_CHURN': [('attack','T1071.004'),('attack','T1048.003')],
    'TLS_WITHOUT_SNI': [('attack','T1573'),('attack','T1071.001')],
    'ARP_SPOOFING': [('attack','T1557.002')],
    'ROGUE_DHCP': [('attack','T1557.003')],
    'NDP_SPOOFING': [('attack','T1557')],
    'ROGUE_IPV6_ROUTER': [('attack','T1557')],
    'DNS_BYPASS': [('attack','T1071.004'),('attack','T1572')],
    'SLOW_SCAN': [('attack','T1046')],
    'OAST_CALLBACK': [('attack','T1071.004')],
    'SEQUENTIAL_SCAN': [('attack','T1046'),('attack','T1018')],
    'SLOW_EXFILTRATION': [('attack','T1041'),('attack','T1048')],
    'DNS_TUNNEL_VOLUME': [('attack','T1071.004'),('attack','T1048.003')],
    'LATERAL_NEW_EDGE': [('attack','T1021')],
    'DIRECT_IP_CONNECT': [('attack','T1071')],
    'LOOKALIKE_DOMAIN': [('d3fend','NetworkTrafficAnalysis')],
    'DISTRIBUTED_SYN_FLOOD': [('attack','T1498.001'),('attack','T1499.001')],
    'UDP_REFLECTION': [('attack','T1498.002')],
    'UDP_FLOOD': [('attack','T1498.001')],
    'SHARED_PORT_SCAN': [('attack','T1046')],
    'DISTRIBUTED_BRUTE_FORCE': [('attack','T1110')],
    'ICMP_TUNNEL': [('attack','T1095'),('attack','T1572')],
    'NEW_DESTINATION_PORT': [('d3fend','NetworkTrafficAnalysis'),('attack','T1046')],
    'PROTOCOL_SHIFT': [('d3fend','NetworkTrafficAnalysis')],
    'SERVICE_SHIFT': [('d3fend','NetworkTrafficAnalysis')],
    'VOLUME_SPIKE': [('d3fend','NetworkTrafficAnalysis'),('attack','T1048')],
    'VOLUME_DROP': [('d3fend','NetworkTrafficAnalysis')],
    'VOLUME_SHIFT': [('d3fend','NetworkTrafficAnalysis')],
    'DESTINATION_DRIFT': [('d3fend','NetworkTrafficAnalysis')],
    'REGULAR_INTERVAL': [('attack','T1071')],
    'PORT_53_BURST': [('attack','T1071.004')],
    'INVENTORY_CHANGE': [('attack','T1046')],
    'AI_MODEL_CHANGE': [('owasp','LLM04'),('owasp','LLM05')],
    'AI_EXPOSURE': [('owasp','LLM03')],
    'AI_FAILURES': [('owasp','LLM06')],
    'REJECTED_TOOL': [('owasp','LLM01'),('atlas','AML.T0051')],
    'OBSERVED_ACTIVITY': [('d3fend','NetworkTrafficAnalysis')],
}

WORKFLOWS = {
    'evidence_summary': dict(title='Collect an evidence summary', permission='read', effect='Read retained observations and their coverage.', verification='Source-qualified references are shown.', recovery='No device changes.'),
    'device_changes': dict(title='Review this device', permission='read', effect='Compare observed ports, protocols and inventory.', verification='Compare compatible sensor and interface measurements.', recovery='No device changes.'),
    'ai_readiness': dict(title='Check local AI readiness', permission='read', effect='Check the configured local model and listener.', verification='A local response or a specific unavailable state.', recovery='No device changes.'),
    'refresh_inventory': dict(title='Refresh configured inventory', permission='approval', effect='Run the configured inventory scope only.', verification='Existing inventory receipt records the actual outcome.', recovery='No persistent device changes; stop the job if needed.'),
    'scan_files': dict(title='Scan the configured folder', permission='approval', effect='Read files in the already configured scan folder.', verification='Existing scan receipt records errors and matches.', recovery='Scan does not delete or quarantine files.'),
    'contain': dict(title='Review temporary local containment', permission='approval', effect='Preview a five-minute block for one eligible public IP on this PC.', verification='Existing defense workflow verifies the firewall entry.', recovery='Automatic timeout or remove the exact entry through the existing rollback control.'),
}
for _key, _row in WORKFLOWS.items():
    _row.update(id=_key,version=1,prerequisites=('Retained evidence' if _row['permission']=='read' else 'Configured scope, local operator approval and existing OS authorization'))

CONTEXT = {
    'LAYERED_ACTIVITY': ('Two different signal families occurred for this recorded address and interface in the same hour.', 'Review the signals together. Authorized discovery, scheduled jobs or software changes can explain them; co-occurrence does not prove compromise or independent corroboration.', 'network traffic analysis', 'evidence_summary'),
    'OBSERVED_ACTIVITY': ('This address appeared in committed observations.', 'These are sensor-visible exchanges; observation alone does not establish malicious activity.', 'network traffic analysis', 'evidence_summary'),
    'PORT_SCAN': ('Several ports were probed.', 'Inventory tools and health checks can also probe ports.', 'network service discovery scan', 'device_changes'),
    'HOST_FANOUT': ('One source contacted many destination addresses on the same port within a minute.', 'Inventory scans, service discovery and distributed services can do this. Fanout alone does not establish a scan, lateral movement or successful access.', 'network service discovery', 'device_changes'),
    'SYN_FLOOD': ('The existing detector reported a SYN traffic burst.', 'A burst may overload a listener; retransmissions and load tests are alternatives.', 'network denial service flood', 'evidence_summary'),
    'DNS_TUNNELING': ('The existing detector reported unusual DNS query length.', 'Long names can also belong to legitimate services. Payload and resolver context matter.', 'DNS tunneling exfiltration', 'evidence_summary'),
    'BRUTE_FORCE': ('The threat-signal detector reported repeated connection attempts to one authentication service.', 'Reconnecting clients, health checks and configuration tools also retry. Attempts do not show that a login succeeded.', 'brute force password guessing credential access', 'evidence_summary'),
    'SLOW_BRUTE_FORCE': ('The threat-signal detector reported connection attempts to one authentication service that came faster than a normal client\'s for long enough to add up.', 'A sequential test catches guessing paced below the brute-force window, but scripts, backups and monitors that reconnect every minute or two add up too. Attempts do not show that a login succeeded.', 'brute force password guessing credential access', 'evidence_summary'),
    'HOST_SWEEP': ('The threat-signal detector reported one source contacting many internal hosts.', 'Inventory scanners, backup agents and discovery features sweep subnets too. Contact does not show successful access.', 'remote system discovery network service discovery', 'device_changes'),
    'DATA_EXFILTRATION': ('The threat-signal detector reported a large outbound byte volume to one public address.', 'Cloud backup, file sync, video calls and uploads send the same volume. Reported bytes do not reveal content.', 'exfiltration over alternative protocol command control channel', 'evidence_summary'),
    'BEACONING': ('The threat-signal detector reported connection starts repeating at a near-constant interval.', 'Update checks, telemetry, keep-alives and monitoring agents poll on schedules; timing alone does not establish a beacon.', 'command control application layer protocol encrypted channel', 'device_changes'),
    'DECOY_TOUCH': ('A source contacted a decoy port or unassigned decoy address.', 'Nothing legitimate should use a decoy, so this is high-confidence; a misconfigured client or an operator test are the usual innocent causes.', 'decoy network resource network service discovery', 'evidence_summary'),
    'DGA_DOMAIN': ('A looked-up domain reads like a machine-generated or encoded name.', 'CDNs, trackers and some cloud services also use random-looking names; spelling alone is not evidence of malware.', 'domain generation algorithm dynamic resolution', 'evidence_summary'),
    'DNS_TUNNEL_CHURN': ('One host queried many distinct subdomains of one domain within a minute.', 'DNS tunnels encode data in subdomains, but some telemetry and anti-spam services do the same on purpose.', 'DNS tunneling exfiltration application layer protocol', 'evidence_summary'),
    'DNS_TUNNEL_VOLUME': ('One host looked up new subdomains of one domain whose names could carry more data than the allowance, however slowly.', 'A slow DNS tunnel stays under the churn window on purpose, but some telemetry, anti-spam and anti-malware services encode data in subdomains too.', 'DNS tunneling exfiltration application layer protocol', 'evidence_summary'),
    'LATERAL_NEW_EDGE': ('The threat-signal detector reported an internal host opening a remote-administration service on another internal host for the first time after learning.', 'Attackers who hold one machine reach the next over SSH, SMB, RDP or WinRM, but a new computer, a new admin task or a management agent makes first connections too.', 'lateral movement remote services', 'device_changes'),
    'DIRECT_IP_CONNECT': ('The threat-signal detector reported an internal host connecting to a public address that no DNS answer seen here had named.', 'Implants often call a hard-coded address and skip DNS, but browsers using DNS over HTTPS, peer-to-peer software, VPNs and apps with built-in addresses do the same.', 'application layer protocol command control', 'evidence_summary'),
    'DISTRIBUTED_SYN_FLOOD': ('The threat-signal detector reported many addresses together sending one service connection requests that were mostly never finished.', 'Sender addresses can be forged, so none is named. A service that crashed leaves its real visitors\' requests unfinished too.', 'network denial service direct flood endpoint', 'evidence_summary'),
    'UDP_REFLECTION': ('The threat-signal detector reported large UDP answers from many servers to a host that asked none of them.', 'The servers are misused, not the attacker. A capture that misses the host\'s own questions shows the same, and is marked undecided when it shows nothing the host sent.', 'network denial service reflection amplification', 'evidence_summary'),
    'UDP_FLOOD': ('The threat-signal detector reported very many UDP packets to one host that sent almost nothing back.', 'One-way streams and some VPN or camera traffic are hardly answered either, and sender addresses can be forged.', 'network denial service direct flood', 'evidence_summary'),
    'SHARED_PORT_SCAN': ('The threat-signal detector reported many addresses each trying a few ports of one host, and together a great many that did not open.', 'Unrelated scanners try every host open to the internet. Contact does not show successful access.', 'network service discovery', 'evidence_summary'),
    'DISTRIBUTED_BRUTE_FORCE': ('The threat-signal detector reported many different networks opening one sign-in service of one host within minutes.', 'A service many people use looks the same. A connection does not show a failed or successful login: the service\'s own log does.', 'brute force password guessing credential access', 'evidence_summary'),
    'ICMP_TUNNEL': ('The threat-signal detector reported pings between an internal host and one public address that were large or frequent enough to carry data.', 'Line tests and monitors can send the same pings. Packet contents were not read.', 'non application layer protocol tunneling', 'evidence_summary'),
    'LOOKALIKE_DOMAIN': ('A host looked up or connected to a name that imitates one of the domains listed as worth imitating.', 'Phishing pages and fake login sites use look-alike names, but brands also own many of their look-alikes and typing mistakes land on parked domains.', 'phishing look-alike domain typosquatting homoglyph', 'evidence_summary'),
    'ARP_SPOOFING': ('A local address was claimed by a different hardware address soon after another answered for it.', 'ARP cache poisoning puts an attacker between hosts and their gateway, but failover pairs, virtual machines and replaced devices also rebind addresses.', 'adversary in the middle ARP cache poisoning', 'evidence_summary'),
    'ROGUE_DHCP': ('A DHCP server outside the expected set offered or confirmed an address lease.', 'A rogue DHCP server can hand clients its own gateway and DNS, but a new router, mesh node or phone hotspot also answers DHCP.', 'adversary in the middle DHCP spoofing', 'evidence_summary'),
    'NDP_SPOOFING': ('A local IPv6 address was claimed by a different hardware address soon after another answered for it.', 'Neighbour-discovery spoofing puts an attacker between hosts and their router, but failover pairs, virtual machines and replaced devices also rebind addresses.', 'adversary in the middle IPv6 neighbor discovery spoofing', 'evidence_summary'),
    'ROGUE_IPV6_ROUTER': ('An IPv6 router advertisement came from a router outside the expected set, or an expected router changed its hardware address.', 'A rogue router advertisement can make an attacker the default gateway for every IPv6 host, but a new router, mesh node or virtual machine host also advertises routes.', 'adversary in the middle IPv6 rogue router advertisement', 'evidence_summary'),
    'DNS_BYPASS': ('An internal host sent DNS, DNS over TLS or DNS over HTTPS to a resolver outside the expected set.', 'Malware uses its own resolvers and encrypted DNS to hide lookups and evade filtering, but browsers with secure DNS, VPN clients and some devices do the same.', 'DNS application layer protocol encrypted DNS over HTTPS bypass', 'evidence_summary'),
    'SLOW_SCAN': ('The threat-signal detector reported one source trying many distinct ports on one host, paced too slowly for the port-scan rule.', 'A paced scan stays under rate-based rules on purpose, but file-transfer data connections, service monitors and some peer-to-peer software also open many ports between two hosts.', 'network service discovery scan', 'device_changes'),
    'OAST_CALLBACK': ('A host looked up a name under a public out-of-band testing service such as Interactsh or Burp Collaborator.', 'Scanners and attack payloads make a target resolve a unique callback name to prove that blind injection, request forgery or prompt injection ran; your own authorized scans do the same.', 'out-of-band application security testing interactsh callback blind injection server-side request forgery', 'evidence_summary'),
    'SEQUENTIAL_SCAN': ('The threat-signal detector reported one source whose first contacts to hosts and ports failed far more often than they were answered.', 'A threshold random walk catches scans paced below every window, but a client looking for a moved or stopped service fails its first contacts too.', 'network service discovery scan', 'device_changes'),
    'SLOW_EXFILTRATION': ('The threat-signal detector reported an internal host whose upload to one public address stayed above the allowance until the excess added up.', 'A CUSUM sum catches uploads paced below the volume window, but backup, sync, long video calls and large uploads keep a steady upload too.', 'exfiltration over alternative protocol command control channel', 'evidence_summary'),
    'TLS_WITHOUT_SNI': ('An internal host opened TLS directly to a public address without naming a server.', 'Many command-and-control clients connect to bare addresses, but some apps, VPNs and IoT devices do too.', 'encrypted channel web protocols command control', 'evidence_summary'),
    'IOC_MATCH': ('An address matched an indicator in the operator-supplied local watchlist.', 'Indicator lists go stale and shared hosting reuses addresses. A match is a reason to look, not attribution.', 'threat intelligence indicator network traffic analysis', 'evidence_summary'),
    'NEW_DESTINATION_PORT': ('A destination port was absent from the learned comparison hours.', 'New software, updates or a changed service can explain this. A port does not identify an application.', 'network service discovery', 'device_changes'),
    'PROTOCOL_SHIFT': ('The share of an observed protocol changed.', 'Backups, streaming and upgrades can change the traffic mix.', 'network traffic analysis', 'device_changes'),
    'SERVICE_SHIFT': ('The share of a sensor-reported service changed.', 'A sensor label is an observation, not proof of the installed application.', 'network traffic analysis service', 'device_changes'),
    'VOLUME_SPIKE': ('This device sent more records in this hour than in any learned comparison hour, and at least three times a typical one.', 'Exfiltration, scanning and malware raise traffic, but backups, updates, downloads and new software do too. A record count does not reveal content.', 'network traffic analysis', 'device_changes'),
    'VOLUME_DROP': ('This device sent far fewer records in this hour than the seasonal forecast from its learned hours expected for this time of day.', 'A device that goes quiet may have lost its capture, been switched off, crashed or had a service stopped, but holidays, sleep, a finished download or a moved workload also lower traffic. A record count does not reveal content.', 'network traffic analysis', 'device_changes'),
    'VOLUME_SHIFT': ('This device\'s hourly record count moved to a new level some hours ago and has stayed there, after the daily cycle is taken out.', 'A device that starts sending much more for hours on end may be mining, beaconing, syncing stolen data or scanning slowly, and one that sends much less may have lost a service; a new app, a backup schedule, a firmware update or a changed routine look the same. A record count does not reveal content.', 'network traffic analysis', 'device_changes'),
    'DESTINATION_DRIFT': ('Most of the addresses this device reached in this hour were never reached by it in its learned week, more so than in any learned hour.', 'A device that suddenly talks to mostly new peers may be scanning, spreading, or calling new infrastructure, but a new app, a content-delivery network rotating addresses, peer-to-peer software or travel do the same. Peers are compared by keyed hashes in a small sample, not by name or content.', 'network traffic analysis', 'device_changes'),
    'REGULAR_INTERVAL': ('Connections recur at similar intervals.', 'Scheduled tasks, health checks and updates commonly do this; timing alone does not establish a beacon.', 'command control application layer protocol', 'device_changes'),
    'PORT_53_BURST': ('Many observations used destination port 53 within sixty seconds.', 'This counts observations, not confirmed DNS queries. Streaming, updates and retries can cause bursts.', 'DNS traffic analysis', 'evidence_summary'),
    'INVENTORY_CHANGE': ('A device or reported service changed in the observed inventory.', 'Discovery can miss sleeping or inaccessible devices; absence is not proof that a device left.', 'asset inventory network discovery', 'device_changes'),
    'AI_MODEL_CHANGE': ('The configured local model identity changed.', 'A deliberate model selection may explain the change.', 'AI model supply chain integrity', 'ai_readiness'),
    'AI_EXPOSURE': ('The local AI admission check could not verify local-only operation.', 'Review which processes and devices can reach the AI service.', 'excessive agency access control', 'ai_readiness'),
    'AI_FAILURES': ('Local AI requests repeatedly failed.', 'Memory pressure, busy models and timeouts are common causes.', 'unbounded consumption resource denial', 'ai_readiness'),
    'REJECTED_TOOL': ('The AI broker rejected a tool request.', 'The permission boundary held. Review the request context before attributing intent.', 'prompt injection excessive agency', 'ai_readiness'),
}


def stable(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()[:32]


def _history_by_key(previous):
    """Partition once by exact source/interface/measurement identity.

    Keep input order and references: eligibility, time windows and duplicate
    resolution still belong to each consumer. Preserve scalar fields such as
    an inventory interface explicitly recorded as null. Tuple or unhashable
    keys cannot equal the list form of a current, hashable group key.
    """
    index = defaultdict(list)
    for baseline in previous:
        key = baseline.get('key')
        if isinstance(key, list) and len(key) in {4, 5}:
            try:
                index[tuple(key)].append(baseline)
            except TypeError:
                continue
    return index


def candidate(rule, key, start, end, facts, references, segments, *, gaps=(), source_start=None):
    if len(set(segments))>MAX_DEPENDENCIES:raise ValueError('Pattern source dependency limit exceeded')
    happened, matters, query, workflow = CONTEXT[rule]
    identity = {}
    identity_gaps = []
    if len(key) == 5:
        identity = dict(sensor_name=key[4],sensor_identity_basis='producer_reported')
        identity_gaps.append('Sensor and interface labels are producer-reported; engine, run and rules identity are unverified.')
    elif key[2] == 'suricata-eve':
        identity_gaps.append('Producer sensor identity was not recorded; engine, run and rules identity are unverified.')
    if key[2] == 'suricata-eve' and key[1] == 'unreported':
        identity_gaps.append('The sensor interface was not recorded.')
    return dict(id=stable([rule,key,start,facts]), fingerprint=stable([rule,key,facts.get('port'),facts.get('protocol')]),
        rule=rule,label='Unusual activity to review', device=key[0], interface=key[1],sensor=key[2],measurement=key[3],
        **identity,
        start=utc(start),end=utc(end),source_start=utc(start if source_start is None else source_start),
        what_happened=happened,why_it_matters=matters,what_you_can_do=WORKFLOWS[workflow]['title'],
        workflow=workflow,knowledge_query=query,facts=facts,evidence_refs=references[:24],source_segments=sorted(set(segments)),
        missing_information=list(dict.fromkeys([*identity_gaps,*gaps]))[:16]+['This sensor cannot establish all traffic between other devices.', 'Traffic patterns do not establish AI involvement.'],
        required_measurements={'PORT_53_BURST':'Per-observation timestamps and destination ports',
            'LAYERED_ACTIVITY':'Two fixed signal families with source-qualified references in the same completed hour',
            'HOST_FANOUT':'At least 16 distinct unicast destinations on one TCP or UDP port within 60 seconds, using connection start times',
            'REGULAR_INTERVAL':'At least five distinct connection start times',
            'NEW_DESTINATION_PORT':'At least 24 compatible, finding-free hourly samples',
            'PROTOCOL_SHIFT':'At least 24 compatible, finding-free hourly samples',
            'SERVICE_SHIFT':'Sensor service labels in at least 24 compatible hourly samples',
            'VOLUME_SPIKE':'At least 24 compatible, finding-free hourly samples',
            'VOLUME_DROP':'At least 72 compatible, finding-free hourly samples in the learned week',
            'VOLUME_SHIFT':'At least 72 compatible, finding-free hourly samples in the learned week',
            'DESTINATION_DRIFT':'At least 72 compatible, finding-free hourly samples with peer sketches in the learned week'}.get(rule,'Committed source-qualified observations'),
        state='unreviewed',action_status='not_attempted')


def _sensor_name(data):
    """Missing historic identity stays missing; a name is only a producer claim."""
    if 'sensor_name' not in data:
        return None
    name = safe_text(data['sensor_name'], 'producer sensor name', 128)
    if not name or not name.isprintable() or name != name.strip() or len(name.encode('utf-8')) > 128:
        raise ValueError('Invalid producer sensor name.')
    return name


def _connection_identity(row):
    """Separate the declared identity from the tuple it must consistently own.

    Counters, service refinement and completion can change on a periodic update;
    endpoint addresses, ports and transport cannot silently change with them.
    This validates metadata, not the producer's authenticity.
    """
    data = row['data']
    identity = data['source_id']
    if type(identity) is int and 0 <= identity < 2**64:
        identity = str(identity)
    if type(identity) is not str:
        raise ValueError('Invalid connection identity.')
    identity = safe_text(identity, 'connection identity', 64)
    if not identity or identity != identity.strip():
        raise ValueError('Invalid connection identity.')
    event = PacketEvent(datetime.fromtimestamp(epoch(data['first_seen']), timezone.utc),
        data['src_ip'], data['dst_ip'], data.get('protocol','unknown'),
        src_port=data.get('src_port'), dst_port=data.get('dst_port'),
        interface=data.get('interface'))
    source = safe_text(row['source'], 'connection source', 128)
    reference = safe_text(row['id'], 'connection reference', 128)
    key = (source, event.interface or 'unreported', _sensor_name(data), identity, event.observed_at)
    signature = (event.src_ip, event.dst_ip, event.src_port, event.dst_port, event.protocol)
    return key, signature, (epoch(row['observed_at']), reference)


def analyze_hour(rows, start, end, previous, *, gaps=()):
    """Return compact baselines and bounded candidates, never host actions."""
    groups={}; findings=[]; all_gaps=list(gaps)
    # Periodic updates of a flow retain one identity and one connection start.
    unique={};other=[];conflicts=set();invalid_identity=False
    for row in rows[:MAX_RECORDS]:
        data=row['data']
        if row['category']=='flows' and data.get('source_id') is not None and data.get('first_seen'):
            try:
                key,signature,order = _connection_identity(row)
            except (KeyError,TypeError,ValueError,OverflowError,OSError):
                invalid_identity=True
                continue
            previous_row = unique.get(key)
            if previous_row is not None and previous_row[1] != signature:
                conflicts.add(key)
            elif previous_row is None or order > previous_row[2]:
                unique[key] = (row,signature,order)
        else:other.append(row)
    # Preserve the integrity reason even when the incoming warning list fills
    # the display budget; accumulate each diagnostic once, outside the loop.
    if invalid_identity:
        all_gaps.insert(0,FLOW_IDENTITY_INVALID_GAP)
    if conflicts:
        all_gaps.insert(0,FLOW_IDENTITY_CONFLICT_GAP)
    for row in other+[value[0] for key,value in unique.items() if key not in conflicts]:
        data=row['data'];category=row['category'];source=row['source']
        if category not in {'packets','flows','packet_rollups','findings','network','audit'}:continue
        compacted=category=='packet_rollups' and data.get('kind')=='conversation_v1'
        if category=='packet_rollups' and not compacted:
            if data.get('kind')=='finding_v1':
                rule=data.get('detection',{}).get('rule_id')
                if rule in CONTEXT:
                    event=data.get('event',{})
                    findings.append(candidate(rule,(event.get('src_ip','unknown'),event.get('interface','unreported'),'accepted packet metadata','finding'),start,end,{'preserved_finding':True},[row['id']],[row['id'].split(':')[0]],gaps=all_gaps))
            elif data.get('kind')=='partial_interval':all_gaps.append('Compacted evidence crosses the comparison boundary.')
            continue
        if category in {'network','audit'}:continue
        try:
            device=str(ipaddress.ip_address(data['src_ip']))
            peer=str(ipaddress.ip_address(data['dst_ip']))
        except (KeyError,ValueError,TypeError):
            all_gaps.append('Some source records lack endpoint addresses.');continue
        try:sensor_name=_sensor_name(data)
        except (ValueError,TypeError):
            all_gaps.append('Some source records have invalid producer sensor labels.');continue
        kind='packet' if category=='packets' or compacted else 'flow' if category=='flows' else 'finding'
        if compacted:source='accepted packet metadata'
        key=(device,str(data.get('interface') or 'unreported'),source,kind)
        if sensor_name is not None:key=(*key,sensor_name)
        if key not in groups:
            if len(groups)>=MAX_GROUPS:
                all_gaps.append('Device grouping limit reached.');continue
            groups[key]=dict(records=[],record_refs=[],refs=[],segments=set(),ports=Counter(),protocols=Counter(),services=Counter(),finding=False,times=[],peers=set())
        group=groups[key]
        if row['id'].split(':')[0] not in group['segments'] and len(group['segments'])>=MAX_DEPENDENCIES:
            all_gaps.append('Source dependency limit reached.');continue
        group['segments'].add(row['id'].split(':')[0]);group['refs'].append(row['id']) if len(group['refs'])<24 else None
        group['times'].append(epoch(row['observed_at']))
        group['peers'].add(peer)
        amount=data.get('packet_count',0) if compacted else 1
        if type(amount) is not int or not 1<=amount<=2**53:
            all_gaps.append('Invalid compact packet counter.');continue
        if compacted:
            group['times'].append(epoch(data['last_at']))
            group['timing_limited']=True
        protocol=str(data.get('protocol','unknown')).upper()
        if protocol not in group['protocols'] and len(group['protocols'])>=128:
            all_gaps.append('Protocol grouping limit reached.');continue
        group['protocols'][protocol]+=amount
        port=data.get('dst_port')
        if type(port) is int and 0<=port<=65535 and protocol in {'TCP','UDP'}:
            label=f'{protocol}:{port}'
            if label not in group['ports'] and len(group['ports'])>=256:all_gaps.append('Port grouping limit reached.')
            else:group['ports'][label]+=amount
        service=data.get('app_proto')
        if isinstance(service,str) and len(service)<=64:
            if service in group['services'] or len(group['services'])<128:group['services'][service]+=amount
            else:all_gaps.append('Service grouping limit reached.')
        linked=data.get('findings',[]) if category=='packets' else [data] if category=='findings' else []
        for finding in linked[:32]:
            group['finding']=True
            rule=finding.get('rule_id')
            if rule in CONTEXT and len(findings)<64:
                findings.append(candidate(rule,key,start,end,{'detector':rule,'severity':finding.get('severity')},[row['id']],group['segments'],gaps=all_gaps))
        # Existing pure offline checks take a bounded normalized observation;
        # packet/flow identity remains in the group key and final result.
        if kind=='flow' and (not data.get('source_id') or not data.get('first_seen')):
            all_gaps.append('Connection identity or start time unavailable; cadence cannot be checked.');group['timing_limited']=True
        elif not compacted and len(group['records'])<MAX_GROUP_RECORDS:
            try:
                group['records'].append(PacketEvent(datetime.fromtimestamp(epoch(data['first_seen'] if kind=='flow' else row['observed_at']),timezone.utc),device,peer,protocol,
                    dst_port=port,src_port=data.get('src_port'),byte_count=0))
                group['record_refs'].append(row['id'])
            except (KeyError,TypeError,ValueError):all_gaps.append('Incomplete port or protocol fields were excluded.')
        else:group['timing_limited']=True
    if len(rows)>MAX_RECORDS:all_gaps.append('Hourly read limit reached.')
    all_gaps=list(dict.fromkeys(all_gaps))[:16]
    # Read gaps affect every group in this hour; a group's own work or size
    # limit below must not change another group's eligibility by row order.
    # Every baseline still discloses all of the hour's gaps.
    hour_gaps=tuple(all_gaps)
    baselines=[];results=findings[:64];share_tests=[];shifts=[];turnover_skipped=0
    affected={(key[0],key[1],key[4] if len(key)==5 else None) for key,g in groups.items() if g['finding']}
    affected.update((f['device'],f['interface'],f.get('sensor_name')) for f in findings)
    previous_by_key = _history_by_key(previous) if groups else {}
    for raw_key,group in groups.items():
        key=list(raw_key)
        # One completed hour is one sample. Identical copies add no weight;
        # conflicting copies cannot let arrival order choose what is normal.
        by_hour={};conflicting=set()
        for prior in previous_by_key.get(tuple(key), ()):
            if not start-7*86400<=prior['start']<start:continue
            hour=prior['start']
            if hour in by_hour and by_hour[hour]!=prior:conflicting.add(hour)
            else:by_hour[hour]=prior
        compatible=[p for hour,p in sorted(by_hour.items())
                    if hour not in conflicting and p.get('eligible')]
        if conflicting:
            gap='Conflicting comparison-hour copies were excluded from learning.'
            if gap not in all_gaps:all_gaps.append(gap)
        samples=len(compatible)
        count=sum(group['protocols'].values())
        contaminated=(key[0],key[1],key[4] if len(key)==5 else None) in affected
        eligible=not hour_gaps and not contaminated and count>=20 and max(group['times'])-min(group['times'])>=3000
        baseline=dict(id=stable([key,start]),key=key,start=start,end=end,eligible=eligible,
            count=count,protocols=dict(group['protocols']),ports=dict(group['ports']),services=dict(group['services']),
            peer_sketch=peer_sketch(group['peers']),
            source_segments=sorted(group['segments']),gaps=all_gaps,
            exclusion='Finding-associated hour' if contaminated else 'Insufficient coverage' if not eligible else None)
        if len(json.dumps(baseline).encode())>28000:
            baseline.update(eligible=False,ports={},protocols={},services={},peer_sketch=[],exclusion='Baseline size limit')
            all_gaps.append('An oversized distribution was omitted from learning.')
        baselines.append(baseline)
        # Poll/update time is not connection-start time. All hourly timing
        # checks use only observations in this completed, half-open hour.
        # Keep the reference mapping aligned with the filtered batch.
        scoped=[(record,ref) for record,ref in zip(group['records'],group['record_refs'], strict=False)
                if start<=record.observed_at.timestamp()<end]
        # Arrival order must not choose the supporting page or the representative
        # of simultaneous starts. This sort is inside the existing group cap;
        # input truncation/coverage semantics are unchanged.
        scoped.sort(key=lambda pair: (pair[0].observed_at, pair[1].split(':')[0],
                                      len(pair[1]), pair[1]))
        batch=Batch('retained-'+key[3],key[3],tuple(record for record,_ in scoped),count,0,0,'v1','committed evidence')
        record_refs=[ref for _,ref in scoped]
        try:checks=[] if group.get('timing_limited') else offline_candidates(batch,
            timing_provenance=True,rolling_bursts=True)
        except OfflineError:
            checks=[];all_gaps.append('Heuristic candidate limit reached; existing findings remain available.')
            baseline['eligible']=False;baseline['exclusion']='Heuristic work limit'
        for check in checks:
            # Packet timing often measures ACK/retry cadence, not connection
            # starts. Require connection summaries for beacon-like cadence.
            if check['rule']=='REGULAR_INTERVAL' and key[3]!='flow':continue
            if len(results)>=64:break
            facts = check['evidence']
            references = group['refs']
            segments = group['segments']
            check_gaps = all_gaps
            if check['rule']=='HOST_FANOUT':
                # Numbers refer to this exact bounded batch, not the first
                # page of the device's evidence. Keep late-hour proofs linked.
                facts = dict(facts)
                references = [record_refs[n-1] for n in facts.pop('record_numbers')]
                # Only the sixteen qualifying destination representatives are
                # needed to retain this proof, not unrelated group segments.
                segments = {ref.split(':')[0] for ref in references}
                origin = min(record.observed_at for record in batch.records)
                for offset, stamp in [('first_offset_us','first_seen'),('last_offset_us','last_seen')]:
                    facts[stamp] = (origin + timedelta(microseconds=facts.pop(offset))).isoformat()
            elif check['rule'] in {'REGULAR_INTERVAL','PORT_53_BURST'}:
                facts = dict(facts)
                numbers = facts.pop('record_numbers')
                references = [record_refs[n-1] for n in numbers]
                # Retain dependencies for the full support set even when the
                # 24-reference display page omits part of that evidence.
                segments = {ref.split(':')[0] for ref in references}
                times = [batch.records[n-1].observed_at.timestamp() for n in numbers]
                omitted = max(0,len(references)-24)
                facts.update(first_seen=utc(min(times)),last_seen=utc(max(times)),references_omitted=omitted)
                if omitted:
                    check_gaps = [f'{omitted} supporting observations are outside this review\'s 24-reference page.'] + all_gaps
                if check['rule']=='PORT_53_BURST':
                    # Relative offsets are exact integer microseconds. Preserve
                    # that precision when projecting the selected half-open
                    # window; the completed hour remains the input horizon.
                    origin = min(record.observed_at for record in batch.records)
                    window_start = origin + timedelta(microseconds=facts.pop('start_offset_us'))
                    window_end = min(origin + timedelta(microseconds=facts.pop('end_offset_us')),
                                     datetime.fromtimestamp(end,timezone.utc))
                    facts.update(window_start=window_start.isoformat(timespec='microseconds').replace('+00:00','Z'),
                                 window_end=window_end.isoformat(timespec='microseconds').replace('+00:00','Z'))
            results.append(candidate(check['rule'],key,start,end,facts,references,segments,gaps=check_gaps))
        if samples<MIN_SAMPLES or not baseline['eligible']:continue
        known={port for sample in compatible for port in sample['ports']}
        source_start=min(p['start'] for p in compatible)
        segments=set(group['segments'])|{s for p in compatible for s in p['source_segments']}
        if len(segments)>MAX_DEPENDENCIES:
            all_gaps.append('Comparison source dependency limit reached.');continue
        hours_with=Counter(port for sample in compatible for port in set(sample['ports']))
        seen_once=sum(1 for v in hours_with.values() if v==1)
        turnover=Fraction(seen_once,len(compatible))
        for port,n in group['ports'].items():
            if port not in known and n>=5 and len(results)<64:
                if turnover>NEW_PORT_TURNOVER:
                    turnover_skipped+=1;continue
                protocol,number=port.split(':')
                results.append(candidate('NEW_DESTINATION_PORT',key,start,end,dict(protocol=protocol,port=int(number),observations=n,eligible_hours=samples,
                    ports_in_one_hour=seen_once,new_ports_per_hour=float(round(turnover,4))),
                    group['refs'],segments,source_start=source_start,
                    gaps=([gap] if conflicting else ())))
        # Distribution-free: with exchangeable hours, a new maximum among n+1 has chance 1/(n+1);
        # the ratio to the median keeps ordinary busy hours out.
        learned=sorted(p['count'] for p in compatible if type(p.get('count')) is int and p['count']>0)
        typical=learned[(len(learned)-1)//2] if len(learned)>=MIN_SAMPLES else None
        if typical and count>learned[-1] and count>=VOLUME_SPIKE_RATIO*typical and len(results)<64:
            results.append(candidate('VOLUME_SPIKE',key,start,end,dict(observations=count,typical_hour=typical,
                busiest_learned_hour=learned[-1],times_typical=float(round(Fraction(count,max(1,typical)),1)),
                eligible_hours=samples),group['refs'],segments,source_start=source_start,
                gaps=([gap] if conflicting else ())))
        if len(compatible)>=VOLUME_DROP_SAMPLES and len(results)<64:
            seasonal=holt_winters_forecast({p['start']:p['count'] for p in compatible if type(p.get('count')) is int},start)
            if seasonal:
                expected,scale,residuals=seasonal
                if (expected>=VOLUME_DROP_MIN_FORECAST and count<expected-VOLUME_DROP_SCALES*scale
                        and 3*count<=expected):
                    results.append(candidate('VOLUME_DROP',key,start,end,dict(observations=count,
                        seasonal_forecast=round(expected,1),residual_scale=round(scale,1),
                        forecast_residuals=residuals,eligible_hours=samples),group['refs'],segments,
                        source_start=source_start,gaps=([gap] if conflicting else ())))
        if len(results)<64:
            drift=destination_drift(compatible,group['peers'])
            if drift:
                results.append(candidate('DESTINATION_DRIFT',key,start,end,dict(**drift,eligible_hours=samples),
                    group['refs'],segments,source_start=source_start,gaps=([gap] if conflicting else ())))
        if len(compatible)>=VOLUME_SHIFT_SAMPLES and len(results)<64:
            shift=volume_shift({p['start']:p['count'] for p in compatible if type(p.get('count')) is int},start,count)
            if shift:
                results.append(candidate('VOLUME_SHIFT',key,start,end,dict(observations=count,**shift,
                    eligible_hours=samples),group['refs'],segments,source_start=source_start,
                    gaps=([gap] if conflicting else ())))
        for field,rule in [('protocols','PROTOCOL_SHIFT'),('services','SERVICE_SHIFT')]:
            prior=Counter()
            for sample in compatible:prior.update(sample.get(field,{}))
            total=sum(prior.values());current=sum(group[field].values())
            if not total or not current:continue
            for label,n in group[field].items():
                # Compare the exact rational share delta before rounding it
                # for display. Count products can exceed float's 53-bit range.
                delta=n*total-prior[label]*current
                denominator=current*total
                # Score test with the learned share p=prior/total, scaled by total^2 to stay in integers:
                # (n*total - current*prior)^2 > z^2 * current*prior*(total-prior).
                variance=current*prior[label]*(total-prior[label])
                significant=delta*delta>SHIFT_Z_SQUARED*variance
                # Two-sided normal p-value of the same score statistic. An unchanged share has p = 1; a label that is new
                # to the learned hours (or the only one they had) and changed has p = 0.
                p_value=(1.0 if not delta else 0.0 if not variance
                         else math.erfc(math.sqrt(float(Fraction(delta*delta,variance))/2)))
                share_tests.append(p_value)
                if n>=5 and 100*abs(delta)>=SHARE_SHIFT_POINTS*denominator and significant and len(results)<64:
                    shift=float(round(Fraction(100*delta,denominator),1))
                    shifts.append((len(results),p_value))
                    results.append(candidate(rule,key,start,end,dict(label=label,share_change_points=shift,observations=n,eligible_hours=samples),
                        group['refs'],segments,source_start=source_start,
                        gaps=([gap] if conflicting else ())))
    if shifts:
        cutoff=fdr_cutoff(share_tests,SHIFT_FDR)
        dropped={index for index,p_value in shifts if p_value>cutoff}
        if dropped:
            results=[result for index,result in enumerate(results) if index not in dropped]
            all_gaps.append(f'{len(dropped)} share shifts were left out: across this hour\'s {len(share_tests)} share '
                            f'tests they did not pass the {SHIFT_FDR:.0%} false discovery rate.')
    if turnover_skipped:
        all_gaps.append(f'{turnover_skipped} new destination ports were left out: their device\'s learned hours bring '
                        f'a port no other hour had more often than {float(NEW_PORT_TURNOVER):.0%} of the time.')
    all_gaps=list(dict.fromkeys(all_gaps))[:16]
    for baseline in baselines:baseline['gaps']=all_gaps
    return baselines,results,all_gaps


def holt_winters_forecast(counts,start):
    """Additive Holt-Winters over the hourly counts {hour_start: count} of the week before `start`, season 24.
    Hours with no learned sample take the forecast and do not update the model. Returns (forecast for the hour at
    `start`, robust residual scale, residuals used), or None when there is too little to fit."""
    first=start-7*86400
    series=[counts.get(first+3600*n) for n in range(7*24)]
    while series and series[0] is None:series.pop(0);first+=3600
    if len(series)<2*HW_SEASON:return None
    season=[[v for v in series[h::HW_SEASON] if v is not None] for h in range(HW_SEASON)]
    # The forecast hour of the day needs two learned samples of its own; other quiet hours just start flat.
    if len(season[len(series)%HW_SEASON])<2:return None
    known=[v for v in series if v is not None]
    mean=sum(known)/len(known)
    level,trend=mean,0.0
    seasonal=[sum(values)/len(values)-mean if values else 0.0 for values in season]
    errors=[]
    for n,value in enumerate(series):
        h=n%HW_SEASON
        forecast=level+trend+seasonal[h]
        if value is None:
            level+=trend;continue
        if n>=HW_SEASON:errors.append(abs(value-forecast))
        previous=level
        level=HW_ALPHA*(value-seasonal[h])+(1-HW_ALPHA)*(level+trend)
        trend=HW_BETA*(level-previous)+(1-HW_BETA)*trend
        seasonal[h]=HW_GAMMA*(value-level)+(1-HW_GAMMA)*seasonal[h]
    if len(errors)<2*HW_SEASON:return None
    errors.sort()
    middle=len(errors)//2
    median=errors[middle] if len(errors)%2 else (errors[middle-1]+errors[middle])/2
    # A perfectly regular device still gets a scale of one record, so a single missing record is never a drop.
    return level+trend+seasonal[len(series)%HW_SEASON],max(1.0,1.4826*median),len(errors)


_PEER_KEY = b'megalodon-peer-sketch-v1'


def _peer_hash(address):
    return int.from_bytes(hashlib.blake2b(address.encode(), digest_size=4, key=_PEER_KEY).digest(), 'big')


def peer_sketch(peers):
    """The PEER_SKETCH smallest keyed 32-bit hashes of a set of peer addresses, ascending."""
    return sorted({_peer_hash(peer) for peer in peers})[:PEER_SKETCH]


def _sketch(value):
    """A stored sketch if it is a valid one (ascending, distinct, 32-bit, at most PEER_SKETCH), else None."""
    if (type(value) is not list or len(value)>PEER_SKETCH
            or not all(type(v) is int and 0<=v<2**32 for v in value)
            or any(a>=b for a,b in zip(value,value[1:],strict=False))):
        return None
    return value


def _new_share(hashes,union):
    """(estimated share of `hashes` missing from the set summarized by `union`, sampled count), or None. A full
    union sketch (PEER_SKETCH values) samples only hashes at or under its largest value; a shorter one is exact."""
    if not union:return None
    limit=union[-1] if len(union)>=PEER_SKETCH else 2**32
    sample=[h for h in hashes if h<=limit]
    if len(sample)<DRIFT_SAMPLES:return None
    known=set(union)
    return sum(1 for h in sample if h not in known)/len(sample),len(sample)


def binomial_tail(n,k,p):
    """P(X >= k) for X ~ Binomial(n, p), summed in log space so large n cannot overflow a float."""
    if k<=0 or p>=1:return 1.0
    if k>n:return 0.0
    if p<=0:return 0.0
    log_p,log_q=math.log(p),math.log1p(-p)
    terms=[math.lgamma(n+1)-math.lgamma(i+1)-math.lgamma(n-i+1)+i*log_p+(n-i)*log_q for i in range(k,n+1)]
    top=max(terms)
    return min(1.0,math.exp(top)*sum(math.exp(t-top) for t in terms))


def destination_drift(compatible,peers):
    """DESTINATION_DRIFT facts for this hour's peer set against the learned hours' sketches, or None."""
    learned=[(p['start'],_sketch(p.get('peer_sketch'))) for p in compatible]
    learned=[(start,sketch) for start,sketch in learned if sketch is not None]
    if len(learned)<DRIFT_HOURS or len(peers)<DRIFT_MIN_PEERS:return None
    learned.sort()
    union=[];shares=[]
    for n,(_,sketch) in enumerate(learned):
        # Each learned hour is held to the hours before it, once a day of them is known.
        # Its sketch holds all of its hashes under its own largest value, so those under the union's limit are a
        # uniform sample whichever limit is lower.
        if n>=24:
            seen=_new_share(sketch,union)
            if seen is not None:
                shares.append(seen[0])
        union=sorted(set(union)|set(sketch))[:PEER_SKETCH]
    if len(shares)<24:return None
    now=_new_share(sorted({_peer_hash(peer) for peer in peers}),union)
    if now is None:return None
    share,sampled=now
    shares.sort()
    # The learned hours' mean share is the ordinary churn; this hour must be a one-sided binomial outlier against it.
    churn=max(DRIFT_CHURN_FLOOR,sum(shares)/len(shares))
    new=round(share*sampled)
    tail=binomial_tail(sampled,new,churn)
    if share<DRIFT_SHARE or tail>=DRIFT_P:return None
    week=len(union) if len(union)<PEER_SKETCH else round((PEER_SKETCH-1)*2**32/union[-1])
    return dict(peers_this_hour=len(peers),new_peer_share=round(share,3),sampled_peers=sampled,
                learned_peers_estimate=week,learned_new_share=round(churn,3),binomial_tail=float(f'{tail:.2g}'),
                learned_hours_compared=len(shares))


def changepoint_run_lengths(values,hazard=CP_HAZARD,prior=CP_PRIOR,*,before_last=False):
    """Bayesian online changepoint detection: the posterior over run lengths after the last value, as a list whose
    index r is the number of most recent values in the current run (Adams and MacKay 2007, Normal-Gamma model).
    With before_last, (posterior before the last value, posterior after it), from the same single pass."""
    mu0,kappa0,alpha0,beta0=prior
    # A run of r values has kappa0 + r and alpha0 + r/2 whatever the values, so the Student-t constants are per r.
    constants=[]
    for r in range(len(values)+1):
        kappa,dof=kappa0+r,2*alpha0+r
        constants.append((math.lgamma((dof+1)/2)-math.lgamma(dof/2)-0.5*math.log(dof*math.pi),
                          (kappa+1)/((alpha0+r/2)*kappa),kappa,dof))
    weights=[1.0];means=[mu0];betas=[beta0];previous=None
    for x in values:
        previous=weights
        changed=0.0;grown=[0.0]
        for r,(weight,mean,beta) in enumerate(zip(weights,means,betas,strict=True)):
            log_constant,spread,_,dof=constants[r]
            scale2=beta*spread
            density=math.exp(log_constant-0.5*math.log(scale2)-(dof+1)/2*math.log1p((x-mean)**2/(dof*scale2)))
            changed+=weight*density
            grown.append(weight*density*(1-hazard))
        grown[0]=changed*hazard
        total=sum(grown)
        if not total>0:return (None,None) if before_last else None   # underflow: no answer, not a wrong one
        weights=[w/total for w in grown]
        kappas=[constants[r][2] for r in range(len(means))]
        betas=[beta0]+[b+k*(x-m)**2/(2*(k+1)) for m,k,b in zip(means,kappas,betas,strict=True)]
        means=[mu0]+[(k*m+x)/(k+1) for m,k in zip(means,kappas,strict=True)]
    return (previous,weights) if before_last else weights


def volume_shift(counts,start,count):
    """A level shift in hourly counts {hour_start: count} of the week before `start`, ending with `count` at
    `start`, reported only the first hour it qualifies; or None. Each hour is compared with the median of its own
    hour of the day, which needs two learned samples."""
    hours=sorted(hour for hour in counts if start-7*86400<=hour<start)
    by_hour=defaultdict(list)
    for hour in hours:by_hour[(hour//3600)%24].append(counts[hour])
    def typical(hour):
        values=sorted(by_hour[(hour//3600)%24]);n=len(values)
        return None if n<2 else values[n//2] if n%2 else (values[n//2-1]+values[n//2])/2
    series=[(hour,counts[hour]) for hour in hours if typical(hour) is not None]+[(start,count)]
    if len(series)<=VOLUME_SHIFT_SAMPLES or typical(start) is None:return None
    ratios=[math.log((value+1)/(typical(hour)+1)) for hour,value in series]
    def shifted(values,weights):
        if weights is None:return None
        low,high=VOLUME_SHIFT_RUN
        run=max(range(len(weights)),key=weights.__getitem__)
        if not low<=run<=high or sum(weights[low:high+1])<VOLUME_SHIFT_MASS:return None
        change=sum(values[-run:])/run-sum(values[:-run])/(len(values)-run)
        return (run,change) if abs(change)>=math.log(VOLUME_SHIFT_RATIO) else None
    before,after=changepoint_run_lengths(ratios,before_last=True)
    found=shifted(ratios,after)
    # The hour before counts as already reported only if it could have been: it met the same readiness.
    ready_before=len(hours)-1>=VOLUME_SHIFT_SAMPLES and len(series)-1>VOLUME_SHIFT_SAMPLES
    if found is None or (ready_before and shifted(ratios[:-1],before) is not None):return None
    run,change=found
    return dict(direction='up' if change>0 else 'down',level_ratio=round(math.exp(change),2),run_hours=run,
                run_started=utc(series[-run][0]),learned_hours_compared=len(series)-1)


def fdr_cutoff(p_values,q):
    """The Benjamini-Hochberg cutoff: the largest p-value p_(k) with p_(k) <= k*q/m, or -1 when none passes."""
    ordered=sorted(p_values);m=len(ordered);cutoff=-1.0
    for rank,p_value in enumerate(ordered,1):
        if p_value<=rank*q/m:cutoff=p_value
    return cutoff


def inventory_hour(rows,start,end,previous):
    """Compare observed inventory snapshots; never infer departure or traffic."""
    groups={};baselines=[];changes=[]
    for row in rows:
        if row['category']!='network':continue
        node=row['data'].get('node',{});address=node.get('ip')
        try:address=str(ipaddress.ip_address(address))
        except (TypeError,ValueError):continue
        key=('inventory',node.get('interface','unreported'),row['source'],'inventory')
        if key not in groups:
            if len(groups)>=32:continue
            groups[key]=dict(devices={},segments=set(),limited=False)
        group=groups[key]
        if address not in group['devices'] and len(group['devices'])>=128:
            group['limited']=True;continue
        services=sorted({str(v.get('name',''))[:64] for v in node.get('services',[]) if isinstance(v,dict)})[:16]
        group['devices'][address]=dict(services=services,reference=row['id'])
        group['segments'].add(row['id'].split(':')[0])
    previous_by_key = _history_by_key(previous) if groups else {}
    for key,group in groups.items():
        priors=[p for p in previous_by_key.get(key, ()) if start-7200<=p['start']<start and 'devices' in p]
        prior=max(priors,key=lambda p:p['start']) if priors else None
        if len(group['segments'])>MAX_DEPENDENCIES:continue
        segments=sorted(group['segments'])
        base=dict(id=stable([key,start]),key=list(key),start=start,end=end,eligible=False,count=len(group['devices']),
                  devices=group['devices'],source_segments=segments,ports={},protocols={},services={},gaps=['Inventory snapshots do not measure all device traffic.'])
        # Keep each managed row bounded on large networks. A truncated group
        # remains useful as inventory but cannot generate change candidates.
        if len(json.dumps(base).encode())>28000:continue
        baselines.append(base)
        if not prior or group['limited']:continue
        dependencies=sorted(set(segments)|set(prior['source_segments']))
        if len(dependencies)>MAX_DEPENDENCIES:continue
        for address,current in group['devices'].items():
            if len(changes)>=32:break  # In all, across every group; the loop goes on to record each baseline.
            old=prior['devices'].get(address)
            if old is None or old['services']!=current['services']:
                facts=dict(change='Newly observed device' if old is None else 'Observed service labels changed',
                           previous_services=old['services'] if old else [],observed_services=current['services'])
                changes.append(candidate('INVENTORY_CHANGE',(address,key[1],key[2],key[3]),start,end,facts,
                    [current['reference']]+([old['reference']] if old else []),dependencies,
                    source_start=prior['start'],gaps=['Discovery and service observations can be incomplete.']))
    return baselines,changes
