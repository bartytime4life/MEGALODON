"""More models behind the release fence: catalog pins, families and per-role choices.

Nothing here loads a model or sends a prompt. A saved role is a preference
only: every role stays off while the release fence holds.
"""
import json
import re

import pytest

from megalodon import advisory, ai_provider as provider, local_model_runtime
from megalodon import model_families, model_library, model_roles, support_config
from megalodon.config import Settings
from megalodon.dashboard_assets import DASHBOARD_JS
from megalodon.dashboard_support_config import SUPPORT_CONFIG_HTML, SUPPORT_CONFIG_JS

GIB = 1024 ** 3


def row(name='qwen3:4b', digest='b' * 64):
    return dict(name=name, digest=digest, size_bytes=2 ** 30)


# --- catalog -----------------------------------------------------------------

def test_catalog_entries_are_fully_pinned_and_fit_the_setup_page_limits():
    catalog = model_library.CATALOG
    assert 2 <= len(catalog) <= 8
    assert len({entry.id for entry in catalog}) == len(catalog)
    assert len({(entry.repository, entry.filename) for entry in catalog}) == len(catalog)
    assert len({entry.digest for entry in catalog}) == len(catalog)
    for entry in catalog:
        assert re.fullmatch(r'[a-z0-9-]{1,40}', entry.id)
        assert 1 <= len(entry.title) <= 120
        assert re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,95}/[A-Za-z0-9][A-Za-z0-9._-]{0,95}', entry.repository)
        assert re.fullmatch(r'[a-f0-9]{40}', entry.revision)
        assert re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*\.gguf', entry.filename) and len(entry.filename) <= 120
        assert re.fullmatch(r'[a-f0-9]{64}', entry.digest)
        assert type(entry.size) is int and 0 < entry.size <= 4 * GIB
        assert entry.license in {'Apache-2.0', 'MIT'}
        assert entry.url == ('https://huggingface.co/' + entry.repository + '/resolve/'
                             + entry.revision + '/' + entry.filename)


def test_first_catalog_entry_is_unchanged():
    assert model_library.CATALOG[0] == model_library.Artifact(
        'qwen25-05b-q4km', 'Qwen2.5 0.5B Instruct · Q4_K_M', 'Qwen/Qwen2.5-0.5B-Instruct-GGUF',
        '9217f5db79a29953eb74d5343926648285ec7e67', 'qwen2.5-0.5b-instruct-q4_k_m.gguf',
        491400032, '74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db', 'Apache-2.0')


def test_catalog_has_larger_qwen_models_and_one_other_family():
    by_family = {}
    for entry in model_library.CATALOG:
        by_family.setdefault(model_families.catalog_family(entry.id), []).append(entry)
    assert set(by_family) == set(model_families.FAMILIES)
    assert len(by_family['qwen']) >= 4
    assert max(entry.size for entry in by_family['qwen']) > 2 * GIB


def test_every_catalog_entry_is_documented_with_its_pins():
    text = open('docs/model-library.md', encoding='utf-8').read()
    for entry in model_library.CATALOG:
        for fact in (entry.id, entry.repository, entry.revision, entry.filename, entry.digest, str(entry.size)):
            assert fact in text, (entry.id, fact)


# --- families ----------------------------------------------------------------

def test_family_list_is_closed_and_each_family_has_a_pinned_catalog_entry():
    assert model_families.FAMILIES == ('qwen', 'phi')
    for family in model_families.FAMILIES:
        assert any(model_families.catalog_family(entry.id) == family for entry in model_library.CATALOG)
    assert all(model_families.catalog_family(entry.id) for entry in model_library.CATALOG)


@pytest.mark.parametrize('value,family', [
    ('local:qwen-approved-v1', 'qwen'), ('local:qwen-2.5-7b-instruct-fp16-v1', 'qwen'),
    ('local:phi-3-mini-4k-q4-v1', 'phi'), ('local:qwen-' + 'a' * 96, 'qwen')])
def test_listed_family_ids_are_accepted(value, family):
    assert model_families.valid_model_id(value) is True
    assert model_families.family_of(value) == family
    assert advisory._MODEL_ID.fullmatch(value) is not None


@pytest.mark.parametrize('value', [
    'local:llama-3.2-3b', 'local:gemma-3', 'local:mistral-7b', 'local:deepseek-r1', 'local:phi4-mini',
    'local:qwenx-1', 'local:Qwen-1', 'local:PHI-1', 'local:phi-', 'local:qwen-', 'local:-x', 'local:x',
    'qwen-1', 'phi-1', 'remote:qwen-1', 'local:qwen-a b', 'local:qwen-a\n', ' local:qwen-a',
    'local:qwen-' + 'a' * 97, 'local:phi-a/b', 'local:(?:qwen|phi)-a', '', None, 1, b'local:qwen-a'])
def test_unlisted_families_and_malformed_ids_are_refused(value):
    assert model_families.valid_model_id(value) is False
    assert model_families.family_of(value) is None
    if type(value) is str:
        assert advisory._MODEL_ID.fullmatch(value) is None


def test_every_checker_uses_the_one_family_list():
    from megalodon import qwen_advisory
    import inspect
    assert advisory._MODEL_ID.pattern == model_families.MODEL_ID_PATTERN + r'\Z'
    assert 'model_families' in inspect.getsource(qwen_advisory)
    assert 'local:qwen-' not in inspect.getsource(qwen_advisory)
    assert '/^' + model_families.MODEL_ID_PATTERN + r'(?![\s\S])/u' in DASHBOARD_JS


def test_binding_alias_stays_qwen_only():
    from megalodon import ollama_identity, ollama_generate_contract
    for pattern in (ollama_identity.BINDING_ALIAS_RE, ollama_generate_contract.MODEL_ID_RE):
        assert pattern.fullmatch('local:qwen-approved-v1')
        assert pattern.fullmatch('local:phi-3-mini-4k-q4-v1') is None


# --- per-role file -----------------------------------------------------------

def test_roles_are_the_three_documented_ones():
    assert model_roles.ROLES == (('explain', 'Explain'), ('long_read', 'Long read'), ('search', 'Search'))


def test_role_file_round_trip():
    roles = {'explain': dict(model='qwen3:4b', model_digest='b' * 64),
             'search': dict(model='qwen3-embedding:0.6b', model_digest='c' * 64)}
    raw = model_roles.encode(roles)
    assert len(raw) <= model_roles.MAX_BYTES
    assert model_roles.decode(raw) == roles
    assert model_roles.decode(model_roles.encode({})) == {}


@pytest.mark.parametrize('raw', [
    b'', b'[]', b'{}', b'null', b'{"schema":"megalodon-model-roles-v1"}',
    b'{"schema":"megalodon-model-roles-v2","roles":{}}',
    b'{"schema":"megalodon-model-roles-v1","roles":[]}',
    b'{"schema":"megalodon-model-roles-v1","roles":{},"extra":1}',
    b'{"schema":"megalodon-model-roles-v1","roles":{"deep":{"model":"a:b","model_digest":"' + b'b' * 64 + b'"}}}',
    b'{"schema":"megalodon-model-roles-v1","roles":{"explain":{"model":"a:b"}}}',
    b'{"schema":"megalodon-model-roles-v1","roles":{"explain":{"model":"a b","model_digest":"' + b'b' * 64 + b'"}}}',
    b'{"schema":"megalodon-model-roles-v1","roles":{"explain":{"model":"a:b","model_digest":"' + b'B' * 64 + b'"}}}',
    b'{"schema":"megalodon-model-roles-v1","roles":{"explain":{"model":"a:b","model_digest":"' + b'b' * 63 + b'"}}}',
    b'{"schema":"megalodon-model-roles-v1","roles":{"explain":{"model":"a:b","model_digest":"' + b'b' * 64
    + b'","endpoint":"http://example.invalid"}}}',
    b'{"schema":"megalodon-model-roles-v1","roles":{"explain":null}}',
    b'{"schema":"megalodon-model-roles-v1","roles":{},"roles":{}}',
    b'\xff\xfe', b'{"schema":"megalodon-model-roles-v1","roles":{}} trailing',
    b'[' * 5000,
])
def test_invalid_role_files_are_refused(raw):
    with pytest.raises(ValueError):
        model_roles.decode(raw)


def test_every_role_resolves_to_held_while_the_fence_stands():
    assert local_model_runtime.binding_failure() == 'OWNER_MODEL_BINDING_NOT_RECORDED'
    roles = {name: dict(model='qwen3:4b', model_digest='b' * 64) for name, _ in model_roles.ROLES}
    for name, _label in model_roles.ROLES:
        assert model_roles.resolve(roles, name) == (None, 'OWNER_MODEL_BINDING_NOT_RECORDED')
    assert model_roles.resolve({}, 'explain') == (None, 'OWNER_MODEL_BINDING_NOT_RECORDED')
    with pytest.raises(ValueError):
        model_roles.resolve(roles, 'deep')


def test_snapshot_lists_every_role_with_held_state():
    value = model_roles.snapshot({'search': dict(model='e:1', model_digest='c' * 64)}, 'saved')
    assert value == dict(state='saved', held=True, roles=[
        dict(role='explain', label='Explain', model=None, model_digest=None),
        dict(role='long_read', label='Long read', model=None, model_digest=None),
        dict(role='search', label='Search', model='e:1', model_digest='c' * 64)])


# --- Setup actions -----------------------------------------------------------

@pytest.fixture
def manager(tmp_path, monkeypatch):
    monkeypatch.setattr(support_config, 'interfaces', lambda: [])
    choices = [row(), row('qwen3-embedding:0.6b', 'c' * 64), row('phi3:mini', 'd' * 64)]
    monkeypatch.setattr(provider, 'model_choices', lambda *_a: list(choices))
    value = support_config.SupportConfiguration(Settings(db_path=tmp_path / 'events.db'), home=tmp_path)

    def forbidden(*_a, **_k):
        pytest.fail('a role choice attempted model admission, load or inference')
    for name in ('_admitted', 'status', 'generate', 'test_selected_model'):
        monkeypatch.setattr(provider, name, forbidden)
    monkeypatch.setattr(value.model_lifecycle, 'request', forbidden)
    return value


def role_file(tmp_path):
    return tmp_path / '.config/megalodon/model-roles.json'


@pytest.mark.parametrize('value', [
    dict(action='model_role_set', role='explain', model='qwen3:4b', model_digest='b' * 64),
    dict(action='model_role_set', role='long_read', model='phi3:mini', model_digest='d' * 64),
    dict(action='model_role_set', role='search', model='qwen3-embedding:0.6b', model_digest='c' * 64),
    dict(action='model_role_clear', role='search')])
def test_role_actions_validate(value):
    assert support_config.validate_action(value) == value


@pytest.mark.parametrize('value', [
    dict(action='model_role_set', role='deep', model='qwen3:4b', model_digest='b' * 64),
    dict(action='model_role_set', role='explain', model='qwen3 4b', model_digest='b' * 64),
    dict(action='model_role_set', role='explain', model='qwen3:4b', model_digest='b' * 63),
    dict(action='model_role_set', role='explain', model='qwen3:4b', model_digest=None),
    dict(action='model_role_set', role='explain', model='qwen3:4b'),
    dict(action='model_role_set', role='explain', model='qwen3:4b', model_digest='b' * 64, compute_mode='cpu'),
    dict(action='model_role_set', role='explain', model='qwen3:4b', model_digest='b' * 64, timeout_seconds=5),
    dict(action='model_role_set', role=['explain'], model='qwen3:4b', model_digest='b' * 64),
    dict(action='model_role_clear', role='deep'), dict(action='model_role_clear'),
    dict(action='model_role_clear', role='explain', model='qwen3:4b'),
    dict(action='model_role_clear', role=None)])
def test_bad_role_actions_are_refused(value):
    with pytest.raises(ValueError):
        support_config.validate_action(value)


def test_saving_a_role_writes_a_private_file_and_loads_nothing(manager, tmp_path):
    manager._work(dict(action='model_role_set', role='explain', model='qwen3:4b', model_digest='b' * 64))
    assert manager._job['state'] == 'finished', manager._job['message']
    assert 'No model was loaded and no prompt was sent' in manager._job['message']
    assert 'Explain' in manager._job['message']
    assert 'qwen3:4b' not in manager._job['message']
    path = role_file(tmp_path)
    assert path.stat().st_mode & 0o777 == 0o600
    assert json.loads(path.read_text()) == dict(schema='megalodon-model-roles-v1', roles={
        'explain': dict(model='qwen3:4b', model_digest='b' * 64)})
    roles = manager.snapshot()['model']['roles']
    assert roles['state'] == 'saved' and roles['held'] is True
    assert roles['roles'][0] == dict(role='explain', label='Explain', model='qwen3:4b', model_digest='b' * 64)
    assert roles['roles'][1]['model'] is None and roles['roles'][2]['model'] is None
    # The single saved model is separate and untouched.
    assert not (tmp_path / '.config/megalodon/qwen-profile.json').exists()
    assert manager.settings.ai.enabled is False
    assert local_model_runtime.binding_failure() == 'OWNER_MODEL_BINDING_NOT_RECORDED'


def test_roles_survive_restart_and_can_be_cleared(manager, tmp_path):
    manager._work(dict(action='model_role_set', role='explain', model='qwen3:4b', model_digest='b' * 64))
    manager._work(dict(action='model_role_set', role='search', model='qwen3-embedding:0.6b', model_digest='c' * 64))
    reopened = support_config.SupportConfiguration(Settings(db_path=tmp_path / 'events.db'), home=tmp_path)
    roles = reopened.snapshot()['model']['roles']
    assert roles['state'] == 'restored'
    assert [item['model'] for item in roles['roles']] == ['qwen3:4b', None, 'qwen3-embedding:0.6b']
    reopened._work(dict(action='model_role_clear', role='explain'))
    assert reopened._job['state'] == 'finished', reopened._job['message']
    assert json.loads(role_file(tmp_path).read_text())['roles'] == {
        'search': dict(model='qwen3-embedding:0.6b', model_digest='c' * 64)}
    reopened._work(dict(action='model_role_clear', role='explain'))
    assert reopened._job['state'] == 'finished'
    assert [item['model'] for item in reopened.snapshot()['model']['roles']['roles']] == [
        None, None, 'qwen3-embedding:0.6b']


@pytest.mark.parametrize('name,digest', [('missing:tag', 'b' * 64), ('qwen3:4b', 'c' * 64)])
def test_missing_or_changed_model_cannot_be_saved_for_a_role(manager, tmp_path, name, digest):
    manager._work(dict(action='model_role_set', role='explain', model=name, model_digest=digest))
    assert manager._job['state'] == 'failed'
    assert not role_file(tmp_path).exists()
    assert manager.snapshot()['model']['roles']['roles'][0]['model'] is None


def test_write_failure_keeps_the_earlier_roles(manager, monkeypatch):
    manager._work(dict(action='model_role_set', role='explain', model='qwen3:4b', model_digest='b' * 64))
    before = manager.snapshot()['model']['roles']['roles']

    def failed_write(*_args):
        raise OSError('disk unavailable')
    monkeypatch.setattr(support_config, '_atomic_write', failed_write)
    manager._work(dict(action='model_role_set', role='search', model='qwen3-embedding:0.6b', model_digest='c' * 64))
    assert manager._job['state'] == 'failed'
    assert manager.snapshot()['model']['roles']['roles'] == before


@pytest.mark.parametrize('content', [b'{"schema":"megalodon-model-roles-v1","roles":{"deep":{}}}', b'not json', b''])
def test_invalid_saved_roles_are_reported_and_leave_every_role_off(tmp_path, monkeypatch, content):
    monkeypatch.setattr(support_config, 'interfaces', lambda: [])
    path = role_file(tmp_path)
    path.parent.mkdir(parents=True, mode=0o700)
    path.write_bytes(content)
    path.chmod(0o600)
    value = support_config.SupportConfiguration(Settings(db_path=tmp_path / 'events.db'), home=tmp_path)
    roles = value.snapshot()['model']['roles']
    assert roles['state'] == 'invalid'
    assert all(item['model'] is None for item in roles['roles'])


def test_symlinked_role_file_is_not_followed(tmp_path, monkeypatch):
    monkeypatch.setattr(support_config, 'interfaces', lambda: [])
    target = tmp_path / 'elsewhere.json'
    target.write_bytes(model_roles.encode({'explain': dict(model='qwen3:4b', model_digest='b' * 64)}))
    path = role_file(tmp_path)
    path.parent.mkdir(parents=True, mode=0o700)
    path.symlink_to(target)
    value = support_config.SupportConfiguration(Settings(db_path=tmp_path / 'events.db'), home=tmp_path)
    roles = value.snapshot()['model']['roles']
    assert roles['state'] == 'invalid' and roles['roles'][0]['model'] is None


def test_role_actions_are_in_the_closed_action_lists():
    import sys
    sys.path.insert(0, 'tools')
    try:
        import stage0_ci_receipt
    finally:
        sys.path.remove('tools')
    for name in ('model_role_set', 'model_role_clear'):
        assert name in support_config.ACTION_FIELDS
        assert name in stage0_ci_receipt.SUPPORT_ACTIONS


# --- Setup page --------------------------------------------------------------

def test_setup_page_has_role_controls_and_states_the_hold():
    for control in ('model-role-name', 'model-role-model', 'model-role-save', 'model-role-list'):
        assert 'id="' + control + '"' in SUPPORT_CONFIG_HTML
    for _name, label in model_roles.ROLES:
        assert label in SUPPORT_CONFIG_HTML
    assert 'Roles stay off' in SUPPORT_CONFIG_HTML
    assert "'model-role-save':'model_role_set'" in SUPPORT_CONFIG_JS
    assert json.dumps([name for name, _ in model_roles.ROLES]).replace('"', "'").replace(', ', ',') in SUPPORT_CONFIG_JS
    assert 'model-roles.json' not in SUPPORT_CONFIG_JS      # the page never names the file
    assert 'innerHTML' not in SUPPORT_CONFIG_JS[SUPPORT_CONFIG_JS.index('function rolesChecked'):
                                               SUPPORT_CONFIG_JS.index('function rolesControls')]
