"""How a MEGALODON rule connects to the local security library, as a small read-only graph.

INTEL's connections view starts from a detector rule or review pattern, or from
one library entry (an ATT&CK technique or mitigation, an ATLAS technique or case
study, a D3FEND technique), and shows what is linked to it:

* the ATT&CK, ATLAS and D3FEND entries a rule names (``rule_catalog`` ATT&CK
  ids and ``security_patterns.REFERENCE_LINKS``);
* the library's own relationships between entries, as the publisher states
  them: a mitigation ``mitigates`` a technique, a sub-technique is
  ``subtechnique-of`` its parent, an ATLAS case study ``employs`` a technique;
* other MEGALODON rules that name the same entry.

Everything comes from the active library generation (or the bundled starter
pack while the library needs review) and from MEGALODON's own rule tables. No
evidence, address or finding is read, nothing is downloaded, and a connection
is a reference link, not a claim about this network: a mitigation listed here
is one the publisher relates to the technique, not one this host is missing.

The graph is two steps from its centre at most and bounded (``MAX_NODES``
nodes, ``MAX_NEIGHBOURS`` from any one node); what did not fit is counted in
``more``.
"""
from __future__ import annotations

import re

MAX_NODES = 40
MAX_NEIGHBOURS = 12
KINDS = ('attack', 'atlas', 'd3fend')
RULE_KEY = re.compile(r'[A-Z][A-Z0-9_]{1,63}')
DOCUMENT_KEY = re.compile(r'(attack|atlas|d3fend)@[\w.:-]{1,64}:[\w.-]{1,100}')
NOTE = ('Reference links from the local library and MEGALODON rule tables. They describe how public '
        'catalogues relate entries, not what is present or missing on this network.')


class RelationKeyError(Exception):
    """The key names no rule or library entry. Not a ValueError, so a library read does not take it for damage."""


def rule_links():
    """{rule or pattern id: [(source, identifier), ...]} from the rule catalog and the review pattern table."""
    from .rule_catalog import RULES
    from .security_patterns import REFERENCE_LINKS
    links = {}
    for rule in RULES:
        links.setdefault(rule.rule_id, []).extend(('attack', code) for code in rule.attack)
    for pattern, pairs in REFERENCE_LINKS.items():
        links.setdefault(pattern, []).extend((s, c) for s, c in pairs if s in KINDS)
    return {k: list(dict.fromkeys(v)) for k, v in links.items()}


def rule_titles():
    from .rule_catalog import RULES
    from .security_patterns import CONTEXT
    titles = {pattern: value[0] for pattern, value in CONTEXT.items()}
    titles.update({rule.rule_id: rule.summary for rule in RULES})
    return titles


def build(key, *, lookup, find, neighbours):
    """The graph around ``key``.

    lookup(document_id) -> document dict or None; find(source, identifier) -> document dict or None;
    neighbours(document_id) -> [(relation, other_id, outgoing)] for the library's own relationships.
    A document dict has id, source, identifier, title and url.
    """
    if not isinstance(key, str) or not (RULE_KEY.fullmatch(key) or DOCUMENT_KEY.fullmatch(key)):
        raise RelationKeyError('Name one rule or one ATT&CK, ATLAS or D3FEND library entry')
    links = rule_links()
    titles = rule_titles()
    by_reference = {}
    for rule, pairs in links.items():
        for pair in pairs:
            by_reference.setdefault(pair, []).append(rule)
    nodes, edges, seen_edges = {}, [], set()
    more = 0

    def rule_node(rule):
        return dict(key=rule, kind='rule', source='megalodon', identifier=rule,
                    title=titles.get(rule, rule)[:300], url=None)

    def document_node(row):
        return dict(key=row['id'], kind='reference', source=row['source'], identifier=row['identifier'],
                    title=str(row['title'])[:300], url=row['url'] if str(row['url']).startswith('https://') else None)

    def add(node, depth):
        nonlocal more
        if node['key'] in nodes:
            return True
        if len(nodes) >= MAX_NODES:
            more += 1
            return False
        nodes[node['key']] = dict(node, depth=depth)
        return True

    def edge(origin, relation, target):
        if (origin, relation, target) not in seen_edges:
            seen_edges.add((origin, relation, target))
            edges.append(dict(origin=origin, relation=relation, target=target))

    def around(node_key, depth):
        """Neighbours of one node, at most MAX_NEIGHBOURS; returns the keys added."""
        nonlocal more
        found = []
        if nodes[node_key]['kind'] == 'rule':
            for source, identifier in links.get(node_key, []):
                row = find(source, identifier)
                if row:
                    found.append((document_node(row), (node_key, 'names', row['id'])))
        else:
            row = nodes[node_key]
            for relation, other, outgoing in neighbours(node_key):
                target = lookup(other)
                if target and target['source'] in KINDS:
                    pair = (node_key, relation, other) if outgoing else (other, relation, node_key)
                    found.append((document_node(target), pair))
            for rule in by_reference.get((row['source'], row['identifier']), []):
                found.append((rule_node(rule), (rule, 'names', node_key)))
        found.sort(key=lambda item: (item[0]['kind'] != 'rule', item[0]['source'], item[0]['identifier']))
        added = []
        for count, (node, pair) in enumerate(found):
            if count >= MAX_NEIGHBOURS:
                more += len(found) - count
                break
            if add(node, depth):
                edge(*pair)
                if nodes[node['key']]['depth'] == depth:
                    added.append(node['key'])
        return added

    if RULE_KEY.fullmatch(key):
        if key not in links and key not in titles:
            raise RelationKeyError('Unknown MEGALODON rule')
        add(rule_node(key), 0)
    else:
        row = lookup(key)
        if not row or row['source'] not in KINDS:
            raise RelationKeyError('That entry is not in the active library')
        add(document_node(row), 0)
    for child in around(key, 1):
        around(child, 2)
    return dict(center=key, nodes=list(nodes.values()), edges=edges, more=more, note=NOTE, context_only=True)
