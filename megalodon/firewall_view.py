"""Whether this computer's own firewall lets your network reach a port.

``megalodon listeners``, ``doors`` and ``exposure rank`` name what listens beyond this machine. This says what stands in
front of it: ``blocked``, ``allowed``, ``some`` (only some addresses), ``no_firewall`` or ``not_known``.

The live rules are read with ``nft -j list ruleset``, and where iptables wrote a rule nft cannot spell out, with
``iptables-save``. A made-up first packet is then walked through them in the order the kernel would, with every sender
address at once. A rule this does not understand sends the walk both ways. ``blocked`` is said only when every way ends
in a drop, and ``allowed`` only when every way ends in an accept: a wrong ``blocked`` would be the worst answer here.

Nothing is sent and no rule is changed. A home router's rules cannot be seen from here, so an answer is about your
network, never about the internet.
"""
from __future__ import annotations

from collections import defaultdict
import ipaddress
import itertools
import json
import math
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import tempfile
import time

ANSWERS = ('blocked', 'allowed', 'some', 'no_firewall', 'not_known')
# The most open of two answers: what one address family lets in, the other does not take back. Not known beats `some`.
OPEN = {'blocked': 0, 'some': 1, 'not_known': 2, 'allowed': 3, 'no_firewall': 4}
WORDS = {
    'blocked': 'the firewall here blocks it from your network',
    'allowed': 'the firewall here lets your network reach it',
    'some': 'the firewall here lets only some addresses reach it',
    'no_firewall': 'no firewall on this computer is in front of it',
    'not_known': 'whether a firewall is in front of it is not known',
}
FOLDERS = ('/usr/sbin', '/usr/bin', '/sbin', '/bin')
TOOL_SECONDS = 20
MAX_OUTPUT = 48 * 1024 * 1024
BUDGET_SECONDS = 20.0               # for all the ports of one check: past it an answer is not known
MAX_STEPS = 400_000
MAX_DEPTH = 32
TRACKED_AT = -200                   # where in the order the kernel starts to know a packet's connection
SENT_ON_AT = -100                   # where in the order the kernel changes a packet's destination
MAX_PAIRS = 64                      # network cards times own addresses tried for one port
MAX_ORDERS = 24                     # ways to put chains that share one place in order
MAX_SENT_ON = 512                   # ports tried for one rule that sends ports on
FACTS = ('proc/net/route', 'proc/net/ipv6_route', 'proc/net/fib_trie', 'proc/net/if_inet6',
         'proc/sys/net/ipv4/ip_forward', 'proc/net/ip_tables_names', 'proc/net/ip6_tables_names')
CONTAINER_LINKS = ('docker', 'br-', 'virbr', 'lxdbr', 'incusbr', 'podman', 'cni', 'veth', 'vnet', 'flannel', 'cali')
PROTOCOLS = {1: 'icmp', 6: 'tcp', 17: 'udp', 58: 'ipv6-icmp', 132: 'sctp'}
TABLES = {          # where the old iptables hooks its tables in: (hook, priority) by chain
    'raw': {'PREROUTING': ('prerouting', -300)},
    'mangle': {'PREROUTING': ('prerouting', -150), 'INPUT': ('input', -150), 'FORWARD': ('forward', -150),
               'POSTROUTING': ('postrouting', -150)},
    'nat': {'PREROUTING': ('prerouting', -100)},
    'filter': {'INPUT': ('input', 0), 'FORWARD': ('forward', 0)},
    'security': {'INPUT': ('input', 50), 'FORWARD': ('forward', 50)}}
# Senders that can be on a network. What a rule says about the rest (loopback, multicast) changes no answer.
SENDERS = {4: [(1 << 24, (127 << 24) - 1), (128 << 24, (224 << 24) - 1)],
           6: [(0x2000 << 112, (0x4000 << 112) - 1), (0xfc00 << 112, (0xfe00 << 112) - 1),
               (0xfe80 << 112, (0xfec0 << 112) - 1)]}
NO_EFFECT = frozenset({'counter', 'comment', 'log', 'set', 'flow', 'ct helper', 'ct timeout', 'ct expectation', 'secmark',
                       'masquerade', 'snat'})


class FirewallError(ValueError):
    pass


# ---------------------------------------------------------------- sets of addresses, as sorted ranges of numbers

def _both(a, b):
    out, i, j = [], 0, 0
    while i < len(a) and j < len(b):
        low, high = max(a[i][0], b[j][0]), min(a[i][1], b[j][1])
        if low <= high:
            out.append((low, high))
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return out


def _join(ranges):
    out = []
    for low, high in sorted(ranges):
        if out and low <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], high))
        else:
            out.append((low, high))
    return out


def _without(a, b):
    out = []
    for first, high in a:
        low = first
        for start, end in b:
            if end < low or start > high:
                continue
            if start > low:
                out.append((low, start - 1))
            low = end + 1
            if low > high:
                break
        if low <= high:
            out.append((low, high))
    return out


def _size(ranges):
    return sum(high - low + 1 for low, high in ranges)


# ---------------------------------------------------------------- reading the rules

def _run(name, *words):
    """One listing tool's output, or None where it is not installed. FirewallError where it fails."""
    for folder in FOLDERS:
        path = f'{folder}/{name}'
        try:
            info = os.stat(path)
        except OSError:
            continue
        if stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022 and info.st_mode & 0o111:
            break
    else:
        return None
    with tempfile.TemporaryFile() as out:
        try:
            code = subprocess.run([path, *words], stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.DEVNULL,
                                  timeout=TOOL_SECONDS, check=False, cwd='/',
                                  env=dict(PATH=':'.join(FOLDERS), LC_ALL='C.UTF-8')).returncode
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise FirewallError(f'{name} did not finish: {type(exc).__name__}') from None
        out.seek(0)
        data = out.read(MAX_OUTPUT + 1)
    if code:
        raise FirewallError(f'{name} could not list the rules')
    if len(data) > MAX_OUTPUT:
        raise FirewallError('the firewall rules are too many to read')
    return data.decode('utf-8', 'replace')


def _facts(root='/'):
    found = {}
    for name in FACTS:
        try:
            found[name] = Path(root, name).read_text('utf-8', 'replace')
        except OSError:
            found[name] = ''
    links, numbers = [], []
    try:
        for entry in sorted(os.listdir(Path(root, 'sys/class/net'))):
            try:
                numbers.append(f'{entry} {int(Path(root, "sys/class/net", entry, "ifindex").read_text())}')
            except (OSError, ValueError):
                pass
            links += [f'/sys/class/net/{entry}/{kind}' for kind in ('bridge', 'brport')
                      if Path(root, 'sys/class/net', entry, kind).exists()]
    except OSError:
        pass
    found['bridges'], found['cards'] = '\n'.join(links), '\n'.join(numbers)
    return found


def load():
    """The live rules as a View. FirewallError says why there is no answer."""
    if os.geteuid() != 0:
        raise FirewallError('only root can read the firewall rules; run as root')
    text = _run('nft', '-j', 'list', 'ruleset')
    if text is None:
        raise FirewallError('nft is not installed, so the firewall rules cannot be read; install nftables')
    try:
        listing = json.loads(text) if text.strip() else dict(nftables=[])
    except (ValueError, RecursionError):
        raise FirewallError('nft gave an answer that cannot be read') from None
    facts, saved = _facts(), {}
    for family, name in (('ip', 'iptables'), ('ip6', 'ip6tables')):
        if '"xt"' in text:
            saved[family] = _run(f'{name}-nft-save') or ''
        if facts[f'proc/net/{name.replace("iptables", "ip_tables").replace("ip6tables", "ip6_tables")}_names'].strip():
            # The older kernel tables nft does not list. The tool is run only where such a table is already loaded.
            old = _run(f'{name}-legacy-save')
            if old is None:
                raise FirewallError('old iptables rules are in use and their listing tool is not installed')
            saved[family + '-old'] = old
    return View(listing, facts, saved)


def _address_range(value):
    """(version, low, high) of an address, prefix or range as nft writes them."""
    if isinstance(value, dict) and 'prefix' in value:
        net = ipaddress.ip_network(f'{value["prefix"]["addr"]}/{value["prefix"]["len"]}', strict=False)
        return net.version, int(net[0]), int(net[-1])
    if isinstance(value, dict) and 'range' in value:
        low, high = (ipaddress.ip_address(v) for v in value['range'])
        return low.version, int(low), int(high)
    if isinstance(value, str) and '/' in value:
        net = ipaddress.ip_network(value, strict=False)
        return net.version, int(net[0]), int(net[-1])
    address = ipaddress.ip_address(value)
    return address.version, int(address), int(address)


# ---------------------------------------------------------------- iptables-save, put into nft's words

_MODULES = frozenset({'tcp', 'udp', 'multiport', 'conntrack', 'state', 'comment', 'addrtype', 'limit', 'recent',
                      'hashlimit', 'connlimit', 'pkttype', 'mark', 'icmp', 'icmp6', 'ipv6-icmp', 'rpfilter'})
_QUIET = frozenset({'LOG', 'NFLOG', 'ULOG', 'TCPMSS', 'CHECKSUM', 'CLASSIFY', 'DSCP', 'TOS', 'TTL', 'HL', 'AUDIT',
                    'TRACE', 'SET'})
_TAKES = {'--limit', '--limit-burst', '--comment', '--name', '--mask', '--seconds', '--hitcount', '--reject-with',
          '--log-prefix', '--log-level', '--connlimit-mask', '--connlimit-upto', '--connlimit-above', '--icmp-type',
          '--icmpv6-type', '--dst-type', '--src-type', '--pkt-type', '--mark', '--ctstate', '--state', '--dport', '--sport',
          '--dports', '--sports', '--to-destination', '--to-ports', '-s', '-d', '-i', '-o', '-p', '-m', '-j', '-g',
          '--hashlimit-upto', '--hashlimit-above', '--hashlimit-burst', '--hashlimit-mode', '--hashlimit-name',
          '--hashlimit-htable-expire', '--hashlimit-srcmask', '--hashlimit-dstmask', '--nflog-prefix', '--nflog-group',
          '--set-xmark', '--set-mark', '--rt-type'}


def _match(left, value, no=False, op='=='):
    return dict(match=dict(left=left, op='!=' if no else op, right=value))


def _payload(protocol, field):
    return dict(payload=dict(protocol=protocol, field=field))


def _ports(text):
    return dict(set=[dict(range=[int(x or d) for x, d in zip(p.split(':'), ('0', '65535'), strict=True)]) if ':' in p
                     else int(p) for p in text.split(',')])


def _flags(mask, wanted, no):
    every = 'fin,syn,rst,psh,ack,urg'
    mask, wanted = ([w for w in text.lower().replace('all', every).split(',') if w != 'none'] for text in (mask, wanted))
    return _match({'&': [_payload('tcp', 'flags'), {'|': mask}]}, wanted, no)


def _rule(words, family, chains):
    """One `-A CHAIN ...` line's words as nft expressions. What is not known here becomes `unknown`."""
    out, end, no, protocol, index, recent = [], [], False, 'th', 0, None
    while index < len(words):
        word, index = words[index], index + 1
        if word == '!':
            no = True
            continue
        value = None
        if word in _TAKES:
            value, index = (words[index] if index < len(words) else ''), index + 1
        if word in ('-s', '-d'):
            out.append(_match(_payload(family, 'saddr' if word == '-s' else 'daddr'), value, no))
        elif word in ('-i', '-o'):
            name = value[:-1] + '*' if value.endswith('+') else value
            out.append(_match(dict(meta=dict(key='iifname' if word == '-i' else 'oifname')), name, no))
        elif word == '-p':
            protocol = value if value in ('tcp', 'udp') else 'th'
            out.append(_match(dict(meta=dict(key='l4proto')), int(value) if value.isdigit() else value, no))
        elif word == '-m':
            if value not in _MODULES and value != 'rt':
                out.append(dict(unknown=value))
        elif word in ('--dport', '--dports'):
            out.append(_match(_payload(protocol, 'dport'), _ports(value), no))
        elif word in ('--sport', '--sports'):
            out.append(_match(_payload(protocol, 'sport'), _ports(value), no))
        elif word in ('--ctstate', '--state'):
            out.append(_match(dict(ct=dict(key='state')), dict(set=value.lower().split(',')), no))
        elif word == '--syn':
            out.append(_flags('FIN,SYN,RST,ACK', 'SYN', no))
        elif word == '--tcp-flags':
            out.append(_flags(words[index], words[index + 1], no))
            index += 2
        elif word == '--dst-type':
            out.append(_match(dict(fib=dict(result='type', flags=['daddr'])), dict(set=value.lower().split(',')), no))
        elif word == '--pkt-type':
            out.append(_match(dict(meta=dict(key='pkttype')), 'host' if value == 'unicast' else value, no))
        elif word == '--mark':
            out.append(_match(dict(meta=dict(key='mark')), value, no))
        elif word == '--rt-type':           # an old IPv6 routing header, which ufw drops: no ordinary packet has one
            drops = words[-2:-1] == ['-j'] and words[-1] == 'DROP'
            out.append(dict(never=None) if drops and not no else dict(unknown=word))
        elif word == '--invert':        # rpfilter: a sender the routes do not know
            out.append(dict(never=None))
        elif word in ('--rcheck', '--update', '--limit', '--connlimit-upto', '--connlimit-above', '--hashlimit-upto',
                      '--hashlimit-above'):
            recent = dict(limit=value)
        elif word in ('--icmp-type', '--icmpv6-type'):
            out.append(dict(never=None))
        elif word in ('--set', '--remove', '--rsource', '--rdest', '--rttl') or (word in _TAKES and word not in (
                '-j', '-g', '--to-destination', '--to-ports', '--src-type', '--set-xmark', '--set-mark')):
            pass
        elif word in ('-j', '-g'):
            rest, index = words[index:], len(words)
            end = _target(word, value, rest, chains)
        else:
            out.append(dict(unknown=word))
            while index < len(words) and not words[index].startswith('-') and words[index] != '!':
                index += 1
        no = False
    return out + ([recent] if recent else []) + end


def _target(word, name, rest, chains):
    plain = dict(ACCEPT='accept', DROP='drop', REJECT='reject', RETURN='return', NFQUEUE='queue', QUEUE='queue',
                 NOTRACK='notrack')
    if name in chains:
        return [{'goto' if word == '-g' else 'jump': dict(target=name)}]
    if name in plain:
        return [{plain[name]: None}]
    if name in _QUIET:
        return []
    if name in ('MASQUERADE', 'SNAT'):
        return [dict(accept=None)]
    if name in ('MARK', 'CONNMARK'):
        return [dict(mangle=dict(key=dict(meta=dict(key='mark'))))]
    if name == 'CT':
        return [dict(notrack=None)] if '--notrack' in rest else []
    options = dict(zip(rest[::2], rest[1::2], strict=False))
    if name == 'REDIRECT' and options.get('--to-ports', '0').isdigit():
        port = options.get('--to-ports')
        return [dict(redirect=dict(port=int(port)) if port else None)]
    if name == 'DNAT' and len(rest) == 2:
        found = re.fullmatch(r'(?:\[([0-9a-fA-F:.]+)\]|([0-9.]+)|([0-9a-fA-F:.]+))(?::(\d+))?', options.get('--to-destination', ''))
        if found:
            value = dict(addr=found.group(1) or found.group(2) or found.group(3))
            return [dict(dnat=dict(value, port=int(found.group(4))) if found.group(4) else value)]
    return [dict(xt=dict(type='target', name=name))]


def _saved(text, family):
    """{table: {chain: (policy or None, [rules])}} of an iptables-save listing."""
    tables, chains = {}, None
    for line in text.splitlines():
        if line.startswith('*'):
            chains = tables.setdefault(line[1:].strip(), {})
        elif line.startswith(':') and chains is not None:
            name, policy = line[1:].split()[:2]
            chains[name] = (None if policy == '-' else policy.lower(), [])
        elif line.startswith('-A ') and chains is not None:
            try:
                words = shlex.split(line)
                chains[words[1]][1].append(_rule(words[2:], family, chains))
            except (ValueError, KeyError, IndexError):
                raise FirewallError('an iptables rule cannot be read') from None
    return tables


# ---------------------------------------------------------------- the walk

class View:
    """The rules and this computer's addresses. `answer()` is the question."""

    def __init__(self, listing, facts, saved=None):
        self.chains, self.sets, self.maps = {}, {}, {}
        self.deadline, self.steps = time.monotonic() + BUDGET_SECONDS, 0
        try:
            self._read(listing, saved or {})
            self._place(facts)
        except (KeyError, TypeError, ValueError, AttributeError, RecursionError) as exc:
            if isinstance(exc, FirewallError):
                raise
            raise FirewallError('the firewall rules are in a form this cannot read') from None
        self.hooks = defaultdict(list)
        for chain in self.chains.values():
            if chain.get('hook'):
                self.hooks[chain['hook']].append(chain)
        for chains in self.hooks.values():
            chains.sort(key=lambda c: c['prio'])
        # Of two chains at one place in the order, which goes first is not in the listing. For those that send packets on
        # it can matter, so every order is walked. None where those are too many.
        self.orders = self._orders(self.hooks['prerouting'])
        self.known = {}
        self._onward = None

    @staticmethod
    def _orders(chains):
        places, number = [], 1
        for _, place in itertools.groupby(chains, key=lambda c: c['prio']):
            group = [c for c in place if c['rules'] or c.get('policy') == 'drop']
            if len(group) > 1 and any(c.get('type') == 'nat' for c in group):
                number *= math.factorial(len(group))
                if number > MAX_ORDERS:
                    return None
                places.append(list(itertools.permutations(group)))
            else:
                places.append([group])
        return [list(itertools.chain(*order)) for order in itertools.product(*places)]

    def _read(self, listing, saved):
        opaque = set()
        for item in listing['nftables']:
            kind, value = next(iter(item.items()))
            if kind == 'chain':
                self.chains[value['family'], value['table'], value['name']] = dict(
                    value, rules=[], prio=value.get('prio', 0), devices=value.get('dev') or value.get('devices'))
            elif kind in ('set', 'map'):
                self.sets[value['family'], value['table'], value['name']] = value.get('elem') or []
        for item in listing['nftables']:
            value = item.get('rule')
            if value:
                self.chains[value['family'], value['table'], value['chain']]['rules'].append(value['expr'])
                if any('xt' in e for e in value['expr']) and value['family'] in ('ip', 'ip6'):
                    opaque.add((value['family'], value['table']))
        for family in {f for f, _ in opaque}:
            tables = _saved(saved.get(family) or '', family)
            for table in {t for f, t in opaque if f == family} & set(tables):
                for name, (_, rules) in tables[table].items():
                    chain = self.chains.get((family, table, name))
                    if chain is None and not rules:
                        continue                # listed for form: nothing is hooked in
                    if chain is None or len(chain['rules']) != len(rules):
                        raise FirewallError('the rules changed while they were read, or two tools list them differently')
                    chain['rules'] = rules
        for family in ('ip', 'ip6'):
            for table, chains in _saved(saved.get(family + '-old') or '', family).items():
                for name, (policy, rules) in chains.items():
                    hook, prio = TABLES.get(table, {}).get(name, (None, 0))
                    self.chains[family, f'old {table}', name] = dict(
                        family=family, table=f'old {table}', name=name, hook=hook, prio=prio, policy=policy,
                        type='nat' if table == 'nat' else 'filter', rules=rules, devices=None)

    def _place(self, facts):
        """The network cards a packet can come in by, this computer's own addresses, and where others are."""
        self.own, self.cards, self.routes = {4: [], 6: []}, {4: [], 6: []}, {4: [], 6: []}
        ports = {line.split('/')[4] for line in facts.get('bridges', '').splitlines() if line.endswith('/brport')}
        bridges = {line.split('/')[4] for line in facts.get('bridges', '').splitlines() if line.endswith('/bridge')}
        default = set()
        for line in facts.get('proc/net/route', '').splitlines()[1:]:
            fields = line.split()
            if len(fields) < 8 or not int(fields[3], 16) & 1:
                continue
            target, mask = (int.from_bytes(bytes.fromhex(fields[n]), 'little') for n in (1, 7))
            self.routes[4].append((mask, target, fields[0]))
            self.cards[4].append(fields[0])
            if not mask:
                default.add(fields[0])
        leaf = None
        for line in facts.get('proc/net/fib_trie', '').splitlines():
            text = line.strip()
            if text.startswith('|-- '):
                leaf = text[4:].strip()
            elif text.startswith('/32 host LOCAL') and leaf and not leaf.startswith('127.'):
                self.own[4].append(leaf)
        for line in facts.get('proc/net/if_inet6', '').splitlines():
            fields = line.split()
            if len(fields) >= 6 and fields[5] != 'lo':
                self.own[6].append(str(ipaddress.ip_address(bytes.fromhex(fields[0]))))
                self.cards[6].append(fields[5])
        for line in facts.get('proc/net/ipv6_route', '').splitlines():
            fields = line.split()
            if len(fields) >= 10 and fields[9] != 'lo' and int(fields[8], 16) & 1:
                length = int(fields[1], 16)
                self.routes[6].append((((1 << length) - 1) << (128 - length), int(fields[0], 16), fields[9]))
        for family in (4, 6):
            self.own[family] = list(dict.fromkeys(self.own[family]))
            self.routes[family].sort(reverse=True)
            inner = {c for c in self.cards[family] if c in ports or
                     ((c in bridges or c.startswith(('veth', 'cali', 'flannel'))) and c.startswith(CONTAINER_LINKS)
                      and c not in default)}
            self.cards[family] = [c for c in dict.fromkeys(self.cards[family]) if c not in inner]
        # Rules on a bridge itself are in a table of their own, and are not walked here.
        self.bridged = {c for c in bridges if any(f == 'bridge' and (v['rules'] or v.get('policy') == 'drop')
                                                    for (f, _, _), v in self.chains.items())}
        self.numbers = {name: int(number) for name, number in map(str.split, facts.get('cards', '').splitlines())}
        self.forwarding = facts.get('proc/sys/net/ipv4/ip_forward', '1').strip() != '0'

    # A packet is (sure, address it is sent to, port, sent on, marked, connection state), with every sender it could have.

    def _step(self):
        self.steps += 1
        if self.steps > MAX_STEPS or (self.steps & 255 == 0 and time.monotonic() > self.deadline):
            raise FirewallError('the firewall rules took too long to follow')

    def _elements(self, value, chain):
        """The members a rule's right side names, or None where they are not plain values."""
        if isinstance(value, str) and value.startswith('@'):
            value = self.sets.get((chain['family'], chain['table'], value[1:]))
            if value is None:
                return None
        elif isinstance(value, dict) and 'set' in value:
            value = value['set']
        elif isinstance(value, dict) and not set(value) & {'prefix', 'range', 'elem', 'concat'}:
            return None
        if not isinstance(value, list):
            value = [value]
        return [v['elem']['val'] if isinstance(v, dict) and 'elem' in v else v for v in value]

    def _value(self, left, packet, trip):
        """What one left side is for this packet: ('is', value), ('sender',) or None where it is not known."""
        proto, family, card, out = trip[:4]
        _, address, port, sent_on, marked, state = packet
        kind, what = next(iter(left.items()))
        if kind == 'payload' and isinstance(what, dict) and 'protocol' in what:
            over, field = what['protocol'], what.get('field')
            ours = 'ip' if family == 4 else 'ip6'
            if over in ('ip', 'ip6'):
                if over != ours:
                    return ('never',)
                if field == 'saddr':
                    return ('sender',)
                if field == 'daddr':
                    return ('is', address)
                if field in ('protocol', 'nexthdr'):
                    return ('is', proto)
                return None
            if over in ('tcp', 'udp', 'th'):
                if over != 'th' and over != proto:
                    return ('never',)
                return ('is', port) if field == 'dport' else None
            if over in ('icmp', 'icmpv6', 'igmp', 'arp', 'udplite', 'sctp', 'esp', 'ah', 'gre'):
                return ('never',)
            return None
        if kind == 'meta':
            key = what.get('key')
            known = dict(iifname=card, iif=card, oifname=out, oif=out, l4proto=proto,
                         nfproto='ipv4' if family == 4 else 'ipv6', protocol='ip' if family == 4 else 'ip6', pkttype='host')
            if key in ('iifname', 'iif') and card is None:
                return None
            if key == 'mark' and not marked:
                return ('is', 0)
            return ('is', known[key]) if key in known else None
        if kind == 'ct':
            key = what.get('key')
            if trip[4:] == ('tracking',):
                return None
            if trip[4:] == ('before',):         # nothing is tracked yet, which the kernel calls invalid
                return ('flags', {'invalid'}) if key == 'state' else ('flags', set()) if key == 'status' else None
            if key == 'state':
                return ('flags', {state} | ({'dnat'} if sent_on else set()))
            if key == 'status':
                return ('flags', {'dnat'} if sent_on else set())
            if key == 'direction':
                return ('is', 'original')
            return None
        if kind == 'fib':
            flags = what.get('flags') or []
            if what.get('result') == 'type' and 'daddr' in flags and 'saddr' not in flags:
                return ('is', 'local' if address in self.own[family] else 'unicast')
            if 'saddr' in flags and what.get('result') in ('oif', 'oifname', 'check'):
                return ('route',)               # the sender is taken to be where the routes say it is
        return None

    def _fits(self, value, member, left):
        """Whether one known value is one member: True, False or None."""
        if (isinstance(member, dict) and ('prefix' in member or 'range' in member)) or \
                (isinstance(value, str) and ('.' in value or ':' in value) and isinstance(member, str) and '/' in member):
            if isinstance(value, int):
                low, high = member['range'] if 'range' in member else (None, None)
                return low <= value <= high if type(low) is int and type(high) is int else None
            version, low, high = _address_range(member)
            mine = ipaddress.ip_address(value)
            return mine.version == version and low <= int(mine) <= high
        if value is None:
            return False
        key = left.get('meta', {}).get('key') if isinstance(left.get('meta'), dict) else None
        if key in ('iif', 'oif') and str(member).isdecimal():      # a card by its number, where nft found no name for it
            return None if value not in self.numbers else self.numbers[value] == int(member)
        if key in ('iifname', 'oifname', 'iif', 'oif'):
            return value.startswith(member[:-1]) if str(member).endswith('*') else value == member
        if key in ('l4proto',) or ('payload' in left and left['payload'].get('field') in ('protocol', 'nexthdr')):
            return value == PROTOCOLS.get(member, member)
        if key == 'mark':
            try:
                number, _, mask = str(member).partition('/')
                return value & int(mask or '0xffffffff', 0) == int(number, 0)
            except ValueError:
                return None
        if isinstance(value, str) and ('.' in value or ':' in value) and isinstance(member, str):
            try:
                return ipaddress.ip_address(value) == ipaddress.ip_address(member)
            except ValueError:
                return None
        if type(value) is int and type(member) is not int:
            return None
        return value == member

    def _split(self, left, members, packet, senders, trip):
        """(senders the match holds for, or None where that is not known)."""
        if 'concat' in left:
            found = []
            for member in members:
                self._step()
                parts = member.get('concat') if isinstance(member, dict) else None
                if not parts or len(parts) != len(left['concat']):
                    return None
                here = senders
                for side, part in zip(left['concat'], parts, strict=True):
                    here = self._split(side, [part], packet, here, trip)
                    if here is None:
                        return None
                found += here
            return _join(found)
        value = self._value(left, packet, trip)
        if value is None:
            return None
        if value[0] == 'route':
            return [] if all(m in (False, 0, 'missing') for m in members) else None
        if value[0] == 'flags':
            return senders if any(m in value[1] for m in members) else []
        if value[0] == 'sender':
            ranges = [(low, high) for version, low, high in map(_address_range, members) if version == trip[1]]
            return _both(senders, _join(ranges))
        unsure = False
        for member in members:
            fits = self._fits(value[1], member, left)
            if fits:
                return senders
            unsure = unsure or fits is None
        return None if unsure else []

    def _matches(self, test, packet, senders, trip, chain):
        """(held, not held, sure) for one match."""
        left, op, right = test['left'], test['op'], test['right']
        if '&' in left:
            base, mask = left['&']
            if base == dict(payload=dict(protocol='tcp', field='flags')):
                if trip[0] != 'tcp':
                    return [], senders, True
                mine = {'syn'} if packet[5] != 'established' else {'ack'}
                names = (mask.get('|') if isinstance(mask, dict) else [mask]) or []
                wanted = right.get('|') if isinstance(right, dict) else right if isinstance(right, list) else [right]
                if all(isinstance(n, str) for n in [*names, *(w for w in wanted if w != 0)]):
                    same = mine & set(names) == {w for w in wanted if w != 0}
                    held = same == (op == '==')
                    return (senders, [], True) if held else ([], senders, True)
            return senders, senders, False
        if op not in ('==', '!=', 'in'):
            value = self._value(left, packet, trip)
            if value and value[0] == 'never':
                return [], senders, True
            if value and value[0] == 'is' and type(value[1]) is int and type(right) is int:
                held = {'<': value[1] < right, '>': value[1] > right, '<=': value[1] <= right, '>=': value[1] >= right}.get(op)
                if held is not None:
                    return (senders, [], True) if held else ([], senders, True)
            return senders, senders, False
        sides = left['concat'] if 'concat' in left else [left]
        if any((self._value(s, packet, trip) or ('',))[0] == 'never' for s in sides):
            return [], senders, True            # a test on another kind of packet fails whichever way it is put
        members = self._elements(right, chain)
        held = None if members is None else self._split(left, members, packet, senders, trip)
        if held is None:
            return senders, senders, False
        rest = _without(senders, held)
        return (rest, held, True) if op == '!=' else (held, rest, True)

    def _chain(self, chain, packets, trip, depth=0):
        """Walk one chain: {'accept': {packet: senders}, 'drop': ..., 'unknown': ..., 'return': ...}."""
        ends = {name: defaultdict(list) for name in ('accept', 'drop', 'unknown', 'return')}
        if depth > MAX_DEPTH:
            raise FirewallError('the firewall rules call each other too deeply')
        for rule in chain['rules']:
            if not packets:
                break
            onward = defaultdict(list)
            for packet, senders in packets.items():
                self._rule(rule, packet, senders, trip, chain, ends, onward, depth)
            packets = {packet: _join(ranges) for packet, ranges in onward.items() if ranges}
        for packet, senders in packets.items():
            ends['return'][packet] += senders
        return {name: {p: _join(r) for p, r in found.items() if r} for name, found in ends.items()}

    def _rule(self, rule, packet, senders, trip, chain, ends, onward, depth):
        for expression in rule:
            self._step()
            if not senders:
                return
            kind, value = next(iter(expression.items()))
            doubt = (False, *packet[1:])
            if kind == 'match':
                held, missed, sure = self._matches(value, packet, senders, trip, chain)
                onward[packet if sure else doubt] += missed
                packet, senders = packet if sure else doubt, held
            elif kind == 'never':
                onward[packet] += senders
                return
            elif kind == 'limit':               # under the limit or over it: both happen
                onward[packet] += senders
            elif kind == 'unknown' or (kind == 'xt' and isinstance(value, dict) and value.get('type') == 'match'):
                onward[doubt] += senders
                packet = doubt
            elif kind in ('accept', 'drop'):
                ends[kind][packet] += senders
                return
            elif kind == 'reject':
                ends['drop'][packet] += senders
                return
            elif kind == 'return':
                ends['return'][packet] += senders
                return
            elif kind in ('jump', 'goto'):
                back = self._call(value['target'], {packet: senders}, trip, chain, ends, depth)
                for each, found in back.items():
                    (ends['return'] if kind == 'goto' else onward)[each] += found
                return
            elif kind == 'vmap':
                packet, senders = self._verdicts(value, packet, senders, trip, chain, ends, onward, depth)
            elif kind in ('dnat', 'redirect'):
                target = self._sent_to(kind, value, packet, trip)
                if target is None:
                    ends['unknown'][doubt] += senders
                else:
                    ends['accept'][(packet[0], *target, True, *packet[4:])] += senders
                return
            elif kind == 'notrack':
                packet = (*packet[:5], 'untracked')
            elif kind == 'mangle' and isinstance(value, dict):
                left = value.get('key') or {}
                if (left.get('meta') or {}).get('key') == 'mark':
                    packet = (*packet[:4], True, packet[5])
                elif 'ct' not in left and 'meta' not in left:
                    ends['unknown'][doubt] += senders       # it rewrites the packet itself
            elif kind not in NO_EFFECT:
                # A verdict or a program this does not know: the packet may end here, or go on.
                ends['unknown'][doubt] += senders
                packet = doubt
        onward[packet] += senders

    def _call(self, name, packets, trip, chain, ends, depth):
        target = self.chains.get((chain['family'], chain['table'], name))
        if target is None:
            raise FirewallError('a firewall rule goes to a chain that is not listed')
        found = self._chain(target, packets, trip, depth + 1)
        for end in ('accept', 'drop', 'unknown'):
            for packet, senders in found[end].items():
                ends[end][packet] += senders
        return found['return']

    def _verdicts(self, value, packet, senders, trip, chain, ends, onward, depth):
        """A verdict map: each member that fits gives its own verdict, and the rest go on to the next expression."""
        data = value['data']
        pairs = self.sets.get((chain['family'], chain['table'], data[1:])) if isinstance(data, str) else data.get('set')
        if pairs is None:
            raise FirewallError('a firewall rule uses a map that is not listed')
        left = value['key']
        if any((self._value(s, packet, trip) or ('',))[0] == 'never' for s in left.get('concat', [left])):
            onward[packet] += senders
            return packet, []
        for key, verdict in pairs:
            self._step()
            members = self._elements(key, chain)
            held = None if members is None else self._split(left, members, packet, senders, trip)
            each = packet
            if held is None:
                held, each = senders, (False, *packet[1:])
                packet = each
            else:
                senders = _without(senders, held)
            if held:
                self._rule([verdict], each, held, trip, chain, ends, onward, depth)
        # Where no member fits, a verdict map does nothing and the rule goes on.
        return packet, senders

    def _sent_to(self, kind, value, packet, trip):
        value = value or {}
        port, address = value.get('port', packet[2]), packet[1]
        if kind == 'dnat':
            address = value.get('addr', address)
            if isinstance(address, str):
                try:
                    if ipaddress.ip_address(address).version != trip[1]:
                        return None
                    address = str(ipaddress.ip_address(address))
                except ValueError:
                    return None
        return (address, port) if isinstance(address, str) and type(port) is int else None

    def _hook(self, hook, packets, trip, ends, later=False, target=None):
        """Every chain at one hook, in order. An accept goes on to the next chain, a drop is the end. The chains that
        send packets on see only the first one of a connection: a later one goes where the first went (`target`)."""
        family = ('ip', 'inet') if trip[1] == 4 else ('ip6', 'inet')
        for chain in self.hooks[hook]:
            if target and chain['prio'] >= SENT_ON_AT:
                packets, target = self._redirected(packets, target), None
            if chain['family'] not in family or (chain.get('type') == 'nat' and (later or hook == 'postrouting')):
                continue
            skipped = {}
            if chain.get('type') == 'nat':      # a packet is sent on once
                skipped = {p: s for p, s in packets.items() if p[3]}
                packets = {p: s for p, s in packets.items() if not p[3]}
            early = ()
            if hook == 'prerouting' and chain['prio'] <= TRACKED_AT:
                early = ('before',) if chain['prio'] < TRACKED_AT else ('tracking',)
            found = self._chain(chain, packets, (*trip, *early))
            packets = defaultdict(list)
            for source in (found['accept'], skipped, {} if chain.get('policy') == 'drop' else found['return']):
                for packet, senders in source.items():
                    packets[packet] += senders
            if chain.get('policy') == 'drop':
                for packet, senders in found['return'].items():
                    ends['drop'][packet] += senders
            for end in ('drop', 'unknown'):
                for packet, senders in found[end].items():
                    ends[end][packet] += senders
            packets = {p: _join(s) for p, s in packets.items()}
        return self._redirected(packets, target) if target else packets

    @staticmethod
    def _redirected(packets, target):
        return {(p[0], *target, True, *p[4:]): s for p, s in packets.items()}

    def _walk(self, proto, family, card, address, port):
        if self.orders is None:
            return [], [], SENDERS[family], set()
        let, kept, doubt, sent, hooks = [], [], [], set(), self.hooks
        try:
            for order in self.orders:
                self.hooks = defaultdict(list, hooks, prerouting=order)
                found = self._ordered(proto, family, card, address, port)
                let, kept, doubt, sent = _join(let + found[0]), _join(kept + found[1]), _join(doubt + found[2]), sent | found[3]
        finally:
            self.hooks = hooks
        doubt = _join(doubt + _both(let, kept))         # what one order lets in and another keeps out
        let, kept = _without(let, doubt), _without(kept, doubt)
        return let, kept, doubt, sent

    def _ordered(self, proto, family, card, address, port):
        """Where a first packet to this address and port ends: (let in, kept out, not known, where it was sent on)."""
        every = SENDERS[family]
        if card in self.bridged or any(c['family'] == 'netdev' or c.get('hook') == 'ingress' for c in self.chains.values()
                                       if c.get('hook') and (c['rules'] or c.get('policy') == 'drop') and self._on(c, card)):
            return [], [], every, set()
        groups, let, kept, doubt = self._pass(proto, family, card, (True, address, port, False, False, 'new'), None)
        if proto == 'tcp':
            # A connection that may start but not go on is neither let in nor kept out: another computer sees it open.
            for target, senders in groups.items():
                start = (True, address, port, False, False, 'established')
                _, let_on, kept_on, doubt_on = self._pass(proto, family, card, start, target)
                doubt = _join(doubt + _both(senders, doubt_on) + _without(_both(senders, kept_on), let_on))
        return _without(let, doubt), _without(_without(kept, let), doubt), doubt, {t for t in groups if t}

    def _pass(self, proto, family, card, start, target):
        """One packet's whole way in: ({where it was sent on, or None: senders let in}, let in, kept out, not known)."""
        ends = {name: defaultdict(list) for name in ('accept', 'drop', 'unknown')}
        later, trip, groups = start[5] == 'established', (proto, family, card, None), defaultdict(list)
        for packet, senders in self._hook('prerouting', {start: SENDERS[family]}, trip, ends, later, target).items():
            goal = packet[1:3] if packet[3] else None
            groups[goal] += []
            if not packet[3] or packet[1] in self.own[family]:
                packets = self._hook('input', {packet: senders}, trip, ends, later)
            else:
                number = int(ipaddress.ip_address(packet[1]))
                out = next((name for mask, net, name in self.routes[family] if number & mask == net), None)
                if out is None or (family == 4 and not self.forwarding):
                    ends['unknown'][packet] += senders
                    continue
                packets, trip_on = {packet: senders}, (proto, family, card, out)
                for hook in ('forward', 'postrouting'):
                    packets = self._hook(hook, packets, trip_on, ends, later)
            for last, rest in packets.items():
                ends['accept'][last] += rest
                groups[goal] += rest

        def total(name, sure=None):
            return _join([r for p, s in ends[name].items() for r in s if sure is None or p[0] is sure])
        let, kept = total('accept'), total('drop')
        doubt = _join(total('unknown') + _both(total('accept', False), kept) + _both(total('drop', False), let))
        return {goal: _join(senders) for goal, senders in groups.items()}, let, kept, doubt

    @staticmethod
    def _on(chain, card):
        devices = chain.get('devices')
        devices = [devices] if isinstance(devices, str) else devices
        return card is None or not devices or card in devices

    def _guarded(self, family):
        """Whether any rule on the way in could stop anything at all."""
        names = ('ip', 'inet', 'netdev', 'bridge') if family == 4 else ('ip6', 'inet', 'netdev', 'bridge')
        for chain in self.chains.values():
            if chain['family'] not in names:
                continue
            if chain.get('hook') in ('prerouting', 'input', 'ingress') and chain.get('policy') == 'drop':
                return True
        seen, left = set(), [c for c in self.chains.values() if c['family'] in names
                             and c.get('hook') in ('prerouting', 'input', 'ingress')]
        while left:
            chain = left.pop()
            key = chain['family'], chain['table'], chain['name']
            if key in seen:
                continue
            seen.add(key)
            for rule in chain['rules']:
                for expression in rule:
                    kind, value = next(iter(expression.items()))
                    steps = [expression]
                    if kind == 'vmap':
                        data = value['data']
                        pairs = self.sets.get((*key[:2], data[1:]), []) if isinstance(data, str) else data.get('set', [])
                        steps = [verdict for _, verdict in pairs]
                    for step in steps:
                        name, what = next(iter(step.items()))
                        if name in ('jump', 'goto'):
                            left.append(self.chains.get((*key[:2], what['target'])) or chain)
                        elif name not in NO_EFFECT | {'match', 'accept', 'return', 'continue', 'limit', 'never', 'dnat',
                                                      'redirect', 'mangle', 'notrack'} and not (
                                name == 'unknown' or (name == 'xt' and (what or {}).get('type') == 'match')):
                            return True
        return False

    def _one(self, proto, port, family, addresses):
        """(answer, who is let in, where it is sent on) for one address family."""
        cards = self.cards[family] or [None]
        pairs = [(card, address) for card in cards for address in addresses]
        if len(pairs) > MAX_PAIRS:
            return 'not_known', None, set()
        whole, totals, sent = _size(SENDERS[family]), [], set()
        for card, address in pairs:
            let, _, doubt, onward = self._walk(proto, family, card, address, port)
            sent |= onward
            totals.append(('not_known' if doubt else 'blocked' if not let else
                           'allowed' if _size(let) * 2 > whole else 'some', let, card))
        answers = {answer for answer, _, _ in totals}
        if answers == {'allowed'}:
            return 'allowed' if self._guarded(family) or sent else 'no_firewall', None, sent
        if 'not_known' in answers:
            return 'not_known', None, sent
        if answers == {'blocked'}:
            return 'blocked', None, sent
        # Different answers by network card or by sender.
        who = [f'anyone on {card}' if answer == 'allowed' else
               ', '.join(_shown(r, family) for r in let[:4]) + (' and more' if len(let) > 4 else '')
               for answer, let, card in totals if answer != 'blocked']
        return 'some', '; '.join(dict.fromkeys(who)), sent

    def _targets(self, addresses):
        """This computer's addresses a listener answers on, by family."""
        found = {4: [], 6: []}
        for text in addresses:
            address = ipaddress.ip_address(text)
            if address.is_unspecified:
                found[address.version] += self.own[address.version]
                if address.version == 6:
                    found[4] += self.own[4]             # [::] takes IPv4 too, unless its program said not to
            else:
                address = getattr(address, 'ipv4_mapped', None) or address
                if not address.is_loopback:
                    found[address.version].append(str(address))
        return {family: list(dict.fromkeys(each)) for family, each in found.items() if each}

    def answer(self, proto, port, addresses=('0.0.0.0', '::')):
        """dict(answer, text, families) for one listening port. Never raises for a rule that cannot be followed."""
        key = proto, port, tuple(addresses)
        if key not in self.known:
            try:
                self.known[key] = self._answer(proto, port, addresses)
            except FirewallError as exc:
                self.known[key] = _said('not_known', str(exc))
            except (KeyError, TypeError, ValueError, AttributeError, IndexError, RecursionError):
                self.known[key] = _said('not_known', 'a firewall rule is in a form this cannot follow')
        return self.known[key]

    def _answer(self, proto, port, addresses):
        targets = self._targets(addresses)
        if not targets:
            return _said('not_known', 'this computer has no network address now')
        families, who, through = {}, [], []
        for family, own in targets.items():
            found, let, _ = self._one(proto, port, family, own)
            families[str(family)] = found
            if let:
                who.append(let)
        for other, family, target in self.onward():
            # Another port that a rule sends to this one: what reaches that, reaches this.
            if other[0] == proto and family in targets and target[1] == port and target[0] in targets[family]:
                found = self._one(proto, other[1], family, self.own[family])[0]
                if OPEN[found] > OPEN[families[str(family)]]:
                    families[str(family)] = found
                    through = [*through, f'through port {other[1]}, which a rule sends here']
            elif target is ANY and OPEN[families.get(str(family), 'allowed')] < 2:
                families[str(family)] = 'not_known'
        answer = max(families.values(), key=OPEN.get)
        if answer == 'no_firewall' and 'blocked' in families.values():
            answer = 'allowed'
        note = '; '.join(who) if answer == 'some' else ''
        if answer in ('allowed', 'no_firewall') and len(families) == 2 and 'blocked' in families.values():
            note = f"over IPv{next(f for f, a in families.items() if a != 'blocked')}, not over the other"
        note = '; '.join(filter(None, [note, *dict.fromkeys(through)]))
        if answer == 'not_known' and not note:
            note = 'it depends on a rule this does not judge'
        return dict(_said(answer, note), families=families)

    def onward(self):
        """[((proto, port), family, (address, port))] of every port a rule here sends somewhere, found from the rules."""
        if self._onward is not None:
            return self._onward
        self._onward, candidates = [], set()
        for chain in self.chains.values():
            for rule in chain['rules']:
                if any('dnat' in e or 'redirect' in e for e in rule):
                    candidates |= self._named(rule)
        for proto, port in sorted(candidates, key=str):
            for family in (4, 6):
                if not self.own[family]:
                    continue
                if port is None:
                    self._onward.append(((proto, None), family, ANY))
                    continue
                for target in sorted(self._one(proto, port, family, self.own[family])[2], key=str):
                    self._onward.append(((proto, port), family, target))
        return self._onward

    @staticmethod
    def _named(rule):
        """The ports one rule that sends packets on is about; port None where it names none, or too many."""
        ports, protos = None, {'tcp', 'udp'}
        for expression in rule:
            test = expression.get('match')
            if not isinstance(test, dict):
                continue
            payload = test['left'].get('payload') or {}
            if payload.get('protocol') in ('tcp', 'udp'):
                protos = {payload['protocol']}
            if (test['left'].get('meta') or {}).get('key') == 'l4proto' and test['right'] in ('tcp', 'udp'):
                protos = {test['right']}
            if payload.get('field') == 'dport' and test['op'] == '==':
                right = test['right']
                values = right['set'] if isinstance(right, dict) and 'set' in right else [right]
                ports = []
                for value in values:
                    if type(value) is int:
                        ports.append(value)
                    elif isinstance(value, dict) and 'range' in value and value['range'][1] - value['range'][0] < MAX_SENT_ON:
                        ports += range(value['range'][0], value['range'][1] + 1)
                    else:
                        return {(proto, None) for proto in protos}
        if ports is None or len(ports) > MAX_SENT_ON:
            return {(proto, None) for proto in protos}
        return {(proto, port) for proto in protos for port in ports}

    def published(self):
        """Ports the rules send to a container or another computer: [dict(protocol, port, to, answer, ...)]. Docker's own
        helper need not be running for these."""
        found = {}
        try:
            for (proto, port), family, target in self.onward():
                if target is not ANY and target[0] not in self.own[family]:
                    found.setdefault((proto, port), set()).add(f'{target[0]}:{target[1]}' if family == 4 else
                                                               f'[{target[0]}]:{target[1]}')
        except (FirewallError, KeyError, TypeError, ValueError, AttributeError, IndexError, RecursionError):
            return [dict(_said('not_known', 'which ports the rules send on could not be followed'), protocol=None, port=None,
                         to=[])]
        return [dict(self.answer(proto, port), protocol=proto, port=port, to=sorted(to))
                for (proto, port), to in sorted(found.items())]


ANY = (None, None)


def _said(answer, note=''):
    return dict(answer=answer, text=WORDS[answer] + (f': {note}' if note else ''), families={})


def _shown(span, family):
    low, high = (ipaddress.IPv4Address if family == 4 else ipaddress.IPv6Address)(span[0]), None
    nets = list(ipaddress.summarize_address_range(low, type(low)(span[1])))
    if len(nets) == 1:
        return str(nets[0].network_address) if nets[0].prefixlen == nets[0].max_prefixlen else str(nets[0])
    high = type(low)(span[1])
    return f'{low} to {high}'


def beside(listening, *, view=None):
    """What stands in front of each port that listens beyond this machine, for a check's result.

    `listening` is [(protocol, port, [addresses])]. Returns dict(ports={'tcp:22': {answer, text, families}},
    published=[...], gap=None or why there is no answer)."""
    gap = None
    if view is None:
        try:
            view = load()
        except (FirewallError, OSError) as exc:
            gap = str(exc)
    merged = {}
    for proto, port, addresses in listening:
        merged.setdefault((proto, port), set()).update(map(str, addresses))
    ports = {f'{proto}:{port}': view.answer(proto, port, sorted(addresses)) if view else _said('not_known', gap)
             for (proto, port), addresses in sorted(merged.items())}
    return dict(ports=ports, published=view.published() if view else [], gap=gap,
                note='About your network, not the internet: a router\'s rules cannot be seen from here, nor can '
                     'programs that filter outside the kernel\'s firewall rules.')
