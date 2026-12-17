"""MISP warninglists keep common values out of the feeds watchlist; the operator's base list is never filtered."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json

import pytest

from megalodon import knowledge_sources, threat_feeds, warninglists
from megalodon.threat_feeds import FeedError, FeedSettings, FeedSource, parse_settings
from megalodon.watchlist import parse_indicator

LISTS = {
    'public-dns-v4': dict(name='List of known IPv4 public DNS resolvers', type='cidr', version=20260829,
                          list=['8.8.8.8', '8.8.4.4', '1.1.1.1', '9.9.9.0/24', 'not-an-ip']),
    'rfc5735': dict(name='Special use IPv4', type='cidr', version=20220705,
                    list=['192.0.2.0/24', '198.51.100.0/24', '127.0.0.0/8']),
    'rfc6761': dict(name='Special-use names', type='hostname', version=20261022, list=['test', 'example', 'localhost']),
    'tranco10k': dict(name='Top 10K', type='hostname', version=20261217,
                      list=['google.com', 'pages.dev', 'github.io', 'mail.example.org', 'bad label!']),
    'url-shortener': dict(name='Shorteners', type='hostname', version=20261014, list=['bit.ly', '.short.example']),
    'cisco_top1000': dict(name='Cisco', type='string', version=20261217, list=['update.vendor.example', '203.0.113.5']),
}


def raw(name, **change):
    return json.dumps(dict(LISTS[name], **change)).encode()


def fetcher(calls, overrides=None):
    def fetch(url, limit):
        assert knowledge_sources.approved_url(url), url
        calls.append(url)
        name = url.split('/lists/')[1].split('/')[0]
        if overrides and name in overrides:
            value = overrides[name]
            if isinstance(value, Exception):
                raise value
            return value, None
        return raw(name), None
    return fetch


def keep(tmp_path, names, **kwargs):
    return warninglists.update(names, tmp_path / 'state', fetch=fetcher([]), **kwargs)


def test_only_a_closed_set_of_list_addresses_is_approved():
    assert knowledge_sources.approved_url(knowledge_sources.WARNINGLIST_URL.format('rfc1918'))
    for name in ('tranco', 'covid', '../rfc1918', 'rfc1918/list.json?'):
        assert not knowledge_sources.approved_url(knowledge_sources.WARNINGLIST_URL.format(name))
    assert set(warninglists.DEFAULT) <= set(knowledge_sources.WARNINGLIST_NAMES)
    with pytest.raises(warninglists.WarninglistError):
        warninglists.check_names(['tranco'])
    with pytest.raises(warninglists.WarninglistError):
        warninglists.check_names(['rfc1918', 'rfc1918'])


@pytest.mark.parametrize('body', [b'', b'[]', b'{"type":"regex","version":1,"list":["x"]}',
                                  b'{"type":"cidr","version":"1","list":["1.1.1.1"]}',
                                  b'{"type":"cidr","version":1,"list":[]}', b'{"type":"cidr","version":1,"list":["x"]}',
                                  b'{' * 40 + b'}' * 40, b'\xff', b'x' * (warninglists.MAX_LIST_BYTES + 1)])
def test_lists_that_are_not_readable_warninglists_are_refused(body):
    with pytest.raises(warninglists.WarninglistError):
        warninglists.parse('rfc1918', body)


def test_matching_covers_ranges_names_and_never_another_owners_subdomain(tmp_path):
    result = keep(tmp_path, list(LISTS))
    assert {n: v['status'] for n, v in result['lists'].items()} == dict.fromkeys(LISTS, 'updated')
    assert result['lists']['public-dns-v4']['invalid'] == 1 and result['lists']['tranco10k']['invalid'] == 1
    guard, report = warninglists.matcher(list(LISTS), tmp_path / 'state')
    assert report['missing'] == []
    cases = {
        '8.8.8.8': 'public-dns-v4', '9.9.9.9': 'public-dns-v4', '9.9.8.0/25': None, '9.9.9.0/25': 'public-dns-v4',
        '198.51.100.7': 'rfc5735', '45.33.32.156': None, '203.0.113.5': 'cisco_top1000',
    }
    for text, expected in cases.items():
        assert guard.match(parse_indicator(text)) == expected, text
    names = {
        'google.com': 'tranco10k', 'mail.google.com': 'tranco10k', 'GOOGLE.com.': 'tranco10k',
        'evil.pages.dev': None, 'x.github.io': None, 'pages.dev': 'tranco10k',
        'mail.example.org': 'tranco10k', 'a.mail.example.org': 'tranco10k', 'example.org': None,
        'c2.bad-domain.test': 'rfc6761', 'localhost': 'rfc6761', 'bit.ly': 'url-shortener',
        'x.short.example': 'rfc6761', 'update.vendor.example': 'rfc6761', 'evil-c2.invalid': None,
    }
    for name, expected in names.items():
        assert guard.match(name) == expected, name
    assert guard.match(('ja3', '72a589da586844d7f0818ce684948eea')) is None
    only = warninglists.matcher(['url-shortener', 'cisco_top1000'], tmp_path / 'state')[0]
    assert only.match('x.short.example') == 'url-shortener' and only.match('short.example') is None
    assert only.match('update.vendor.example') == 'cisco_top1000' and only.match('a.update.vendor.example') is None


def test_a_failed_download_keeps_the_last_good_copy(tmp_path):
    keep(tmp_path, ['rfc5735'])
    result = warninglists.update(['rfc5735', 'rfc6761'], tmp_path / 'state',
                                 fetch=fetcher([], {'rfc5735': b'{"type":"regex"}', 'rfc6761': ValueError('down')}))
    assert result['lists']['rfc5735']['status'] == 'failed' and result['lists']['rfc5735']['entries'] == 3
    assert result['lists']['rfc6761'] == dict(status='failed', error='download failed')
    kept = tmp_path / 'state' / 'warninglists' / 'rfc5735.json'
    assert kept.stat().st_mode & 0o777 == 0o600
    assert warninglists.status(['rfc5735', 'rfc6761'], tmp_path / 'state')['lists']['rfc6761']['kept'] is False


def test_refresh_only_renews_lists_already_kept_and_a_week_old(tmp_path):
    calls = []
    week_ago = datetime.now(timezone.utc) - timedelta(days=8)
    warninglists.update(['rfc5735'], tmp_path / 'state', fetch=fetcher([]), now=week_ago)
    warninglists.update(['rfc6761'], tmp_path / 'state', fetch=fetcher([]))
    result = warninglists.update(['rfc5735', 'rfc6761', 'rfc1918'], tmp_path / 'state', fetch=fetcher(calls),
                                 only_kept_older_than_days=warninglists.REFRESH_DAYS)
    assert {n: v['status'] for n, v in result['lists'].items()} == dict(rfc5735='updated', rfc6761='recent',
                                                                        rfc1918='not_kept')
    assert calls == [knowledge_sources.WARNINGLIST_URL.format('rfc5735')]


FEED = "# synthetic\n8.8.8.8\n198.51.100.7\n45.33.32.156\n"
DOMAINS = "google.com\nevil.pages.dev\nc2.bad-domain.test\nbit.ly\n"


def test_feeds_refresh_drops_or_labels_feed_hits_but_never_the_base_list(tmp_path):
    from tests.test_threat_feeds import Server
    server = Server()
    try:
        base = tmp_path / 'base.watchlist'
        base.write_text('8.8.4.4 # own resolver note\n', encoding='utf-8')
        base.chmod(0o600)
        sources = (FeedSource('ips', server.serve('/ips', FEED)),
                   FeedSource('names', server.serve('/names', DOMAINS), format='domain'))
        settings = FeedSettings(output=str(tmp_path / 'out' / 'feeds.watchlist'), state_dir=str(tmp_path / 'state'),
                                base=str(base), sources=sources,
                                warninglists=('public-dns-v4', 'rfc5735', 'rfc6761', 'tranco10k', 'url-shortener'))
        # Nothing kept yet: nothing is filtered, nothing is downloaded, the gap is reported.
        report = threat_feeds.refresh(settings, list_fetch=lambda *a: pytest.fail('fetched a list never kept'))
        assert report['output']['indicators'] == 8
        assert report['output']['warninglists']['missing'] == list(settings.warninglists)
        assert set(report['warninglists'].values()) == {'not_kept'}
        keep(tmp_path, list(settings.warninglists))
        report = threat_feeds.refresh(settings, list_fetch=lambda *a: pytest.fail('fresh lists refetched'))
        applied = report['output']['warninglists']
        assert report['output']['indicators'] == 3        # base 8.8.4.4 + 45.33.32.156 + evil.pages.dev
        assert applied['hits'] == {'public-dns-v4': 1, 'rfc5735': 1, 'tranco10k': 1, 'rfc6761': 1,
                                   'url-shortener': 1}
        assert applied['by_feed'] == {'ips': 2, 'names': 3} and applied['action'] == 'drop'
        text = (tmp_path / 'out' / 'feeds.watchlist').read_text(encoding='utf-8')
        assert '8.8.4.4' in text and '45.33.32.156' in text and 'evil.pages.dev' in text and '8.8.8.8' not in text
        labelled = FeedSettings(**{**settings.__dict__, 'warninglist_action': 'label'})
        threat_feeds.build_output(labelled)
        text = (tmp_path / 'out' / 'feeds.watchlist').read_text(encoding='utf-8')
        assert 'feed:ips warninglist:public-dns-v4' in text and 'feed:names warninglist:rfc6761' in text
        status = threat_feeds.status(settings)
        assert status['warninglists']['tranco10k']['entries'] == 4
    finally:
        server.close()


def test_settings_parse_and_refuse():
    parsed = parse_settings({'warninglists': ['rfc1918'], 'warninglist_action': 'label'})
    assert parsed.warninglists == ('rfc1918',) and parsed.warninglist_action == 'label'
    assert parse_settings({}).warninglists == warninglists.DEFAULT
    assert parse_settings({'warninglists': []}).warninglists == ()
    for raw_settings in ({'warninglists': 'rfc1918'}, {'warninglists': ['nope']}, {'warninglist_action': 'block'},
                         {'warninglists': ['rfc1918'] * 2}, {'warninglists': [1]}):
        with pytest.raises(FeedError):
            parse_settings(raw_settings)


def test_cli_status_and_update(tmp_path, capsys, monkeypatch):
    from megalodon.cli import main
    config = tmp_path / 'settings.toml'
    config.write_text(f'[feeds]\nstate_dir = "{tmp_path}/s"\nwarninglists = ["rfc5735"]\n', encoding='utf-8')
    monkeypatch.setattr(knowledge_sources, 'fetch', fetcher([]))

    def code(*argv):
        with pytest.raises(SystemExit) as exit_:
            main(list(argv))
        return exit_.value.code
    assert code('feeds', 'warninglists', '--config', str(config)) == 1
    capsys.readouterr()
    assert code('feeds', 'warninglists', '--update', '--config', str(config)) == 0
    out = json.loads(capsys.readouterr().out)
    assert out['lists']['rfc5735']['status'] == 'updated' and 'CC0' in out['attribution']
    assert code('feeds', 'warninglists', '--config', str(config)) == 0
