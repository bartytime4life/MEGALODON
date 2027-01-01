"""What stands in front of an open port: the rules recorded from real firewalls, and how the reader fails."""
import json
import os
from pathlib import Path

import pytest

from megalodon import exposure
from megalodon import firewall_view as view
from megalodon import listener_watch, open_doors

HERE = Path(__file__).parent / 'fixtures/firewall_view'
CASES = {c['name']: c for c in json.loads((HERE / 'cases.json').read_text())['cases']}
RECORDED = [json.loads(p.read_text()) for p in sorted((HERE / 'recorded').glob('*.json'))]


def built(saved):
    return view.View(saved['nft'], saved['facts'], dict(ip=saved['iptables'], ip6=saved['ip6tables']))


def test_every_case_was_recorded():
    assert {r['name'] for r in RECORDED} == set(CASES)


@pytest.mark.parametrize('saved', RECORDED, ids=[r['name'] for r in RECORDED])
def test_each_answer_is_the_expected_one_and_fits_what_connected(saved):
    case, rules = CASES[saved['name']], built(saved)
    for key, expected in case['expect'].items():
        protocol, port = key.split(':')
        said = rules.answer(protocol, int(port))
        assert said['answer'] == expected, (key, said)
        for family, answer in case.get('families', {}).get(key, {}).items():
            assert said['families'][family] == answer
        through = saved['reached'][case.get('through', {}).get(key, key)]
        got = sum(len(by) for by in through.values())
        # Two neighbours tried over each address family.
        assert {'blocked': got == 0, 'allowed': got >= 2, 'no_firewall': got == 4, 'some': 0 < got < 4,
                'not_known': True}[said['answer']], (key, through)
        for family, answer in said['families'].items():
            assert not (answer == 'blocked' and saved['reached'][key][family]), (key, family)
    assert [f'{p["protocol"]}:{p["port"]}' for p in rules.published()] == case.get('published', [])


FACTS = {
    'proc/net/route': 'Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n'
                      'lan0\t00000000\t0500090A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n'
                      'lan0\t0000090A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n',
    'proc/net/fib_trie': '           |-- 10.9.0.1\n              /32 host LOCAL\n',
    'proc/net/if_inet6': '', 'proc/sys/net/ipv4/ip_forward': '1\n'}


def rules(*expressions, policy='drop', hook='input', kind='filter', more=(), saved=None, facts=None):
    chain = dict(family='inet', table='t', name='c', type=kind, hook=hook, prio=0, policy=policy)
    listing = [dict(table=dict(family='inet', name='t')), dict(chain=chain), *more]
    listing += [dict(rule=dict(family='inet', table='t', chain='c', expr=list(e))) for e in expressions]
    return view.View(dict(nftables=listing), facts or FACTS, saved)


def test_a_rule_it_does_not_know_is_never_read_as_blocked_or_allowed():
    for strange in (dict(tproxy=dict(port=1)), dict(synproxy=None), dict(quota=dict(val=1)), dict(made_up=1),
                    dict(xt=dict(type='target', name='TARPIT')), dict(queue=None), dict(mangle=dict(key=dict(
                        payload=dict(protocol='tcp', field='dport')), value=1))):
        for policy in ('accept', 'drop'):
            assert rules([strange], policy=policy).answer('tcp', 9000)['answer'] == 'not_known', strange
    match = dict(match=dict(op='==', left=dict(payload=dict(protocol='ip', field='ttl')), right=5))
    assert rules([match, dict(accept=None)]).answer('tcp', 9000)['answer'] == 'not_known'
    assert rules([match, dict(drop=None)]).answer('tcp', 9000)['answer'] == 'blocked'


def test_rules_too_long_deep_or_broken_give_no_answer(monkeypatch):
    loop = [dict(chain=dict(family='inet', table='t', name='a'))]
    again = rules([dict(jump=dict(target='c'))], more=loop)
    assert again.answer('tcp', 9000)['answer'] == 'not_known'
    missing = rules([dict(jump=dict(target='gone'))])
    assert missing.answer('tcp', 9000)['text'].endswith('goes to a chain that is not listed')
    monkeypatch.setattr(view, 'MAX_STEPS', 3)
    assert 'too long' in rules(*[[dict(counter=None)]] * 9).answer('tcp', 9000)['text']
    with pytest.raises(view.FirewallError):
        view.View(dict(nftables=[dict(rule=dict(family='ip'))]), FACTS)


def test_rules_at_the_network_card_are_not_judged():
    listing = [dict(chain=dict(family='netdev', table='t', name='i', hook='ingress', prio=0, policy='accept', dev='lan0')),
               dict(rule=dict(family='netdev', table='t', chain='i', expr=[dict(drop=None)]))]
    assert view.View(dict(nftables=listing), FACTS).answer('tcp', 9000)['answer'] == 'not_known'
    other = json.loads(json.dumps(listing).replace('lan0', 'other0'))
    assert view.View(dict(nftables=other), FACTS).answer('tcp', 9000)['answer'] in ('allowed', 'no_firewall')


OLD = """*filter
:INPUT DROP [0:0]
:FORWARD ACCEPT [0:0]
:in - [0:0]
-A INPUT -i lan0 -p tcp -g in
-A in -s 10.9.0.0/24 -p tcp -m tcp --dport 9000 -m comment --comment "a note -j DROP" -j ACCEPT
-A in -p tcp -m tcp --dport 9001 -m recent --update --seconds 30 --hitcount 6 --name x --mask 255.255.255.255 --rsource -j DROP
-A in -p tcp -m tcp --dport 9001 -j ACCEPT
-A in -p tcp -m set --match-set friends src -m tcp --dport 9002 -j ACCEPT
-A in -p tcp -m mark --mark 0x10/0xff -j ACCEPT
COMMIT
*nat
:PREROUTING ACCEPT [0:0]
-A PREROUTING -p tcp -m tcp --dport 8088 -j DNAT --to-destination 10.9.0.77:80
-A PREROUTING -p tcp -m tcp --dport 8099 -j REDIRECT --to-ports 9100
COMMIT
"""


def test_old_iptables_rules_are_walked_from_their_own_listing():
    old = view.View(dict(nftables=[]), FACTS, {'ip-old': OLD})
    assert [old.answer('tcp', p)['answer'] for p in (9000, 9001, 9002, 9003)] == ['some', 'allowed', 'not_known', 'blocked']
    assert old.answer('tcp', 9000)['text'].endswith('10.9.0.0/24')
    assert [(p['port'], p['to'], p['answer']) for p in old.published()] == [(8088, ['10.9.0.77:80'], 'allowed')]
    assert old.answer('udp', 9000)['answer'] == 'blocked'
    with pytest.raises(view.FirewallError):
        view.View(dict(nftables=[]), FACTS, {'ip-old': '*filter\n-A nowhere "unfinished\n'})


def test_a_rule_that_sends_every_port_on_leaves_none_called_blocked():
    send = [dict(chain=dict(family='inet', table='t', name='n', type='nat', hook='prerouting', prio=-100, policy='accept')),
            dict(rule=dict(family='inet', table='t', chain='n', expr=[
                dict(match=dict(op='==', left=dict(payload=dict(protocol='tcp', field='dport')), right=dict(range=[1, 9999]))),
                dict(redirect=dict(port=9000))]))]
    assert rules(more=send).answer('tcp', 9000)['answer'] == 'not_known'


def test_a_listener_only_on_this_computer_or_one_address():
    both = rules([dict(match=dict(op='==', left=dict(payload=dict(protocol='ip', field='daddr')), right='10.9.0.1')),
                  dict(accept=None)])
    assert both.answer('tcp', 9000, ['10.9.0.1'])['answer'] == 'allowed'
    assert both.answer('tcp', 9000, ['10.9.0.2'])['answer'] == 'blocked'
    assert both.answer('tcp', 9000, ['127.0.0.1'])['answer'] == 'not_known'


@pytest.mark.parametrize(('uid', 'tool', 'said'), [(1000, None, 'run as root'), (0, None, 'nft is not installed'),
                                                   (0, 'junk', 'cannot be read')])
def test_without_the_rules_every_port_is_not_known(monkeypatch, uid, tool, said):
    monkeypatch.setattr(os, 'geteuid', lambda: uid)
    monkeypatch.setattr(view, '_run', lambda *words: tool)
    front = view.beside([('tcp', 22, ['0.0.0.0'])])
    assert front['ports']['tcp:22']['answer'] == 'not_known' and said in front['gap'] and not front['published']


def test_old_tables_nobody_can_list_stop_the_answer(monkeypatch):
    monkeypatch.setattr(os, 'geteuid', lambda: 0)
    monkeypatch.setattr(view, '_run', lambda name, *words: '{"nftables": []}' if name == 'nft' else None)
    monkeypatch.setattr(view, '_facts', lambda: dict(dict.fromkeys(view.FACTS, ''), **{'proc/net/ip_tables_names': 'filter\n'}))
    with pytest.raises(view.FirewallError, match='old iptables rules'):
        view.load()


def test_it_is_said_beside_each_listener_and_never_lowers_one():
    entry = dict(protocol='tcp', port=11434, scope='all', addresses=['0.0.0.0:11434'], programs=[], owners_known=True)
    inner = dict(entry, where=['abc'])
    front = listener_watch.firewall({'tcp:11434': entry, 'container/tcp:11434': inner,
                                     'tcp:1': dict(entry, scope='loopback')}, view=rules())
    assert {key: said['answer'] for key, said in front['ports'].items()} == {'tcp:11434': 'blocked'}


def test_a_door_keeps_its_severity_and_says_what_is_in_front(monkeypatch):
    import ipaddress
    door = dict(port=11434, endpoint=None, addresses=[ipaddress.ip_address('0.0.0.0')], scope='network',
                processes=[dict(pid=1, program='/usr/bin/ollama', uid=100, name='ollama', args=[])])
    monkeypatch.setattr(open_doors, 'recognise', lambda listener: [('ollama', 'program')])
    found = {}
    for name, walls in (('shut', rules()), ('open', rules(policy='accept'))):
        found[name] = open_doors.check(found=[door], questions=dict(ollama=lambda *a: 'open'), view=walls)['findings'][0]
    assert found['shut']['severity'] == found['open']['severity']
    assert (found['shut']['firewall'], found['open']['firewall']) == ('blocked', 'no_firewall')


def test_the_rank_moves_but_nothing_is_hidden_or_lowered():
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc)
    doors = [dict(rule_id='OPEN_DATA', severity='HIGH', port=p, service=str(p)) for p in (1, 2)]
    front = dict(ports={'tcp:1': view._said('blocked'), 'tcp:2': view._said('allowed'), 'tcp:3': dict(answer='made up')})
    record = dict(at=now.isoformat(), ran=True, exit_code=1, result=dict(findings=doors, gaps=[], firewall=front))
    ranked = exposure.rank(record, None, now=now)['services']
    assert [(s['port'], s['severity'], s['firewall']) for s in ranked] == [(2, 'HIGH', 'allowed'), (1, 'HIGH', 'blocked')]
    assert any('your network' in reason for reason in ranked[1]['reasons'])


def chain(name, kind, hook, prio, *expressions, policy='accept'):
    return [dict(chain=dict(family='inet', table='t', name=name, type=kind, hook=hook, prio=prio, policy=policy)),
            *(dict(rule=dict(family='inet', table='t', chain=name, expr=list(e))) for e in expressions)]


def test_before_connections_are_tracked_the_first_packet_is_invalid():
    # Found with random rules against a real kernel: a drop of "invalid" there stops every new connection.
    invalid = [dict(match={'op': 'in', 'left': dict(ct=dict(key='state')), 'right': 'invalid'}), dict(drop=None)]
    for prio, answers in ((-300, ('blocked',)), (-200, ('not_known',)), (-150, ('allowed', 'no_firewall'))):
        found = view.View(dict(nftables=chain('early', 'filter', 'prerouting', prio, invalid)), FACTS)
        assert found.answer('tcp', 9000)['answer'] in answers, prio


def test_two_chains_at_one_place_that_send_a_port_on_are_tried_in_both_orders():
    port = dict(match=dict(op='==', left=dict(payload=dict(protocol='tcp', field='dport')), right=9000))
    shut = dict(match=dict(op='==', left=dict(payload=dict(protocol='tcp', field='dport')), right=9001))
    listing = (chain('one', 'nat', 'prerouting', -100, [port, dict(redirect=dict(port=9001))])
               + chain('two', 'nat', 'prerouting', -100, [port, dict(redirect=dict(port=9002))])
               + chain('in', 'filter', 'input', 0, [shut, dict(drop=None)]))
    for order in (listing, listing[2:4] + listing[:2] + listing[4:]):
        assert view.View(dict(nftables=order), FACTS).answer('tcp', 9000)['answer'] == 'not_known'


def nat(name, to, prio=-100):
    """One chain that sends port 9000 on to another port."""
    return [dict(chain=dict(family='inet', table='t', name=name, type='nat', hook='prerouting', prio=prio, policy='accept')),
            dict(rule=dict(family='inet', table='t', chain=name, expr=[PORT_9000, dict(redirect=dict(port=to))]))]


PORT_9000 = dict(match=dict(op='==', left=dict(payload=dict(protocol='tcp', field='dport')), right=9000))


@pytest.mark.parametrize('open_port', [1, 2, 3])
def test_three_chains_at_one_place_may_each_be_the_first(open_port):
    only = dict(match=dict(op='==', left=dict(payload=dict(protocol='tcp', field='dport')), right=open_port))
    three = [*nat('a', 1), *nat('b', 2), *nat('d', 3)]
    assert rules([only, dict(accept=None)], more=three).answer('tcp', 9000)['answer'] == 'not_known'
    assert rules([dict(accept=None)], more=three).answer('tcp', 9000)['answer'] == 'allowed'
    many = [part for n in range(6) for part in nat(f'x{n}', n + 1)]
    assert rules([dict(accept=None)], more=many).answer('tcp', 9000)['answer'] == 'not_known'


def test_a_network_card_given_by_its_number():
    by_number = [dict(match=dict(op='==', left=dict(meta=dict(key='iif')), right=2)), dict(accept=None)]
    assert rules(by_number).answer('tcp', 9000)['answer'] == 'not_known', 'no number is known for any card'
    for number, expected in (('2', 'allowed'), ('7', 'blocked')):
        facts = dict(FACTS, cards=f'lan0 {number}\n')
        assert rules(by_number, facts=facts).answer('tcp', 9000)['answer'] == expected


@pytest.mark.parametrize('family,hook', [('netdev', 'ingress'), ('inet', 'ingress')])
def test_an_empty_chain_at_the_network_card_that_drops_is_not_judged(family, hook):
    def with_policy(policy):
        chain = dict(family=family, table='n', name='i', type='filter', hook=hook, prio=0, policy=policy, dev='lan0')
        return rules(policy='accept', more=[dict(chain=chain)]).answer('tcp', 9000)['answer']
    assert with_policy('drop') == 'not_known' and with_policy('accept') == 'no_firewall'


def test_an_old_rule_on_the_way_out_to_a_container_counts():
    def published(last):
        saved = {'ip-old': '*nat\n:PREROUTING ACCEPT [0:0]\n-A PREROUTING -p tcp -m tcp --dport 8088 -j DNAT '
                           '--to-destination 10.9.0.77:80\nCOMMIT\n*mangle\n:POSTROUTING ACCEPT [0:0]\n'
                           f'{last}COMMIT\n*filter\n:FORWARD ACCEPT [0:0]\nCOMMIT\n'}
        return view.View(dict(nftables=[]), FACTS, saved).published()[0]['answer']
    assert published('') == 'allowed'
    assert published('-A POSTROUTING -p tcp -m tcp --dport 80 -j DROP\n') == 'blocked'
