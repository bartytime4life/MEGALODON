"""INTEL connections: a bounded, read-only graph around one rule or library entry."""
import pytest

from megalodon import knowledge_relations as relations
from megalodon.knowledge import KnowledgeLibrary


@pytest.fixture(scope='module')
def library(tmp_path_factory):
    return KnowledgeLibrary(home=tmp_path_factory.mktemp('home'))


def _keys(value):
    return {n['identifier'] for n in value['nodes']}


def test_a_rule_reaches_its_technique_the_mitigations_and_the_other_rules_naming_it(library):
    value = library.relations('PORT_SCAN')
    assert value['center'] == 'PORT_SCAN' and value['nodes'][0]['key'] == 'PORT_SCAN' and value['context_only']
    assert value['generation']
    nodes = {n['identifier']: n for n in value['nodes']}
    assert nodes['T1046']['depth'] == 1 and nodes['T1046']['source'] == 'attack'
    assert nodes['T1046']['url'].startswith('https://attack.mitre.org/')
    assert {'SLOW_SCAN', 'SEQUENTIAL_SCAN', 'HOST_FANOUT'} <= set(nodes)
    mitigations = {e['origin'] for e in value['edges'] if e['relation'] == 'mitigates'}
    assert mitigations and all(nodes[k.rsplit(':', 1)[1]]['identifier'].startswith('M') for k in mitigations)
    keys = {n['key'] for n in value['nodes']}
    assert all(e['origin'] in keys and e['target'] in keys for e in value['edges'])
    assert ('PORT_SCAN', 'names', nodes['T1046']['key']) in {(e['origin'], e['relation'], e['target'])
                                                            for e in value['edges']}


def test_a_library_entry_can_be_the_centre_and_the_graph_stays_bounded(library):
    centre = library.relations('PORT_SCAN')['nodes'][1]['key']
    value = library.relations(centre)
    assert value['nodes'][0]['key'] == centre and len(value['nodes']) <= relations.MAX_NODES
    assert max(n['depth'] for n in value['nodes']) <= 2
    assert value['more'] >= 0 and 'PORT_SCAN' in _keys(value)


def test_the_starter_pack_answers_the_same_when_the_library_needs_review(tmp_path):
    library = KnowledgeLibrary(home=tmp_path)
    served = library.relations('LATERAL_NEW_EDGE')
    library._use_starter()
    fallback = library.relations('LATERAL_NEW_EDGE')
    assert fallback['generation'] == library.seed_generation
    assert _keys(fallback) == _keys(served) and len(fallback['edges']) == len(served['edges'])


@pytest.mark.parametrize('key', ['', 'port_scan', 'NOT_A_RULE', 'kev@x:CVE-2024-3400', 'attack@x:T1046/../x',
                                 'A' * 70, None, 7])
def test_unknown_or_malformed_keys_are_refused(library, key):
    with pytest.raises(ValueError):
        library.relations(key)


def test_a_wide_neighbourhood_is_cut_and_counted():
    docs = {f'attack@1:T{n:04d}': dict(id=f'attack@1:T{n:04d}', source='attack', identifier=f'T{n:04d}',
                                       title='t', url='https://example.org/') for n in range(200)}
    hub = 'attack@1:T0000'

    def neighbours(key):
        if key == hub:
            return [('mitigates', k, False) for k in docs if k != hub]
        return [('subtechnique-of', f'attack@1:T{int(key[-4:]) + 100:04d}', True)] if int(key[-4:]) < 100 else []
    value = relations.build(hub, lookup=docs.get, find=lambda s, c: None, neighbours=neighbours)
    assert len(value['nodes']) <= relations.MAX_NODES
    assert sum(1 for e in value['edges'] if hub in (e['origin'], e['target'])) == relations.MAX_NEIGHBOURS
    assert value['more'] > 0


def test_only_https_links_are_passed_on():
    docs = {'attack@1:T0001': dict(id='attack@1:T0001', source='attack', identifier='T0001', title='t',
                                   url='javascript:alert(1)')}
    value = relations.build('attack@1:T0001', lookup=docs.get, find=lambda s, c: None, neighbours=lambda k: [])
    assert value['nodes'][0]['url'] is None


def test_a_refused_key_leaves_the_installed_library_in_service(tmp_path):
    library = KnowledgeLibrary(home=tmp_path)
    served = library.relations('PORT_SCAN')['generation']
    for key in ('NOT_A_RULE', 'attack@2000-01-01:T9999'):
        with pytest.raises(ValueError):
            library.relations(key)
    assert library.fallback is False and library.state['error'] is None
    assert library.relations('PORT_SCAN')['generation'] == served != library.seed_generation


def test_the_list_view_follows_each_link_to_its_outer_end():
    from megalodon.dashboard_relations import RELATIONS_JS
    assert 'other=a.depth>b.depth?a:b;' in RELATIONS_JS
