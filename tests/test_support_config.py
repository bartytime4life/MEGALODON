"""Fixed setup permissions, request boundaries, persistence and capture-to-chart flow."""
from dataclasses import replace
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
from threading import Thread
from types import SimpleNamespace

import pytest

from megalodon import dashboard, support_config as config, support_services
from megalodon.config import Settings, AISettings, DashboardSettings
from megalodon.companion_automation import CompanionAutomation, local_default_config
from megalodon.managed_capture import ManagedCapture, capture_commands
from megalodon.offline.tshark import FIELDS


def test_unavailable_interfaces_leave_setup_unselected_and_retry(tmp_path, monkeypatch):
    def denied():
        raise PermissionError('Interface list unavailable')

    monkeypatch.setattr(config.socket, 'if_nameindex', denied)
    setup = config.SupportConfiguration(Settings(), home=tmp_path)
    try:
        assert setup._settings['interface'] == ''
        assert config.interfaces() == []
        with pytest.raises(ValueError, match='existing local network interface'):
            config.valid_interface('eth0')
        monkeypatch.setattr(config.socket, 'if_nameindex', lambda: [(1, 'demo0')])
        assert config.valid_interface('demo0') == 'demo0'
        assert setup._settings['interface'] == ''
    finally:
        setup.close()


@pytest.fixture
def manager(tmp_path, monkeypatch):
    monkeypatch.setattr(config, 'interfaces', lambda:[dict(name='eth0',default=True,up=True)])
    monkeypatch.setattr(config, 'capture_tools_available', lambda:True)
    monkeypatch.setattr(dashboard, '_tool_management_user', lambda:True)
    monkeypatch.setattr(config, 'SupportSensors', lambda home: SimpleNamespace(start=lambda interface:None,stop=lambda:None,snapshot=lambda:{}))
    home=tmp_path/'home'
    home.mkdir(mode=0o700)
    worker=CompanionAutomation(local_default_config(home),AISettings())
    value=config.SupportConfiguration(Settings(db_path=home/'data/events.db'),worker,home=home,
                                     run=lambda *a:(b'',0))
    return value


@pytest.mark.parametrize('body', [
    None, [], {'action':'shell'}, {'action':'capture_start','interface':'eth0','command':'id'},
    {'action':'capture_start','interface':'any'}, {'action':'capture_start','interface':'eth0;id'},
    {'action':'capture_start','interface':[]}, {'action':'capture_start'},
    {'action':'nmap_configure','nmap_target':'8.8.8.8'}, {'action':'nmap_configure','nmap_target':'10.0.0.0/8'},
    {'action':'nmap_configure','nmap_target':'::1'}, {'action':'clamav_configure','scan_folder':'/'},
    {'action':'clamav_configure','scan_folder':'../Downloads'}, {'action':'qwen_check','url':'http://remote'},
    {'action':'geography_disable','url':'http://remote'},
    {'action':'wireshark_inspect','interface':'eth0'},
    {'action':'wireshark_inspect','path':'/tmp/capture.pcap'},
    {'action':'wireshark_inspect','filter':'tcp'},
])
def test_only_fixed_actions_and_bounded_scopes(manager,body):
    with pytest.raises(ValueError):
        manager.start(body)
    assert manager.snapshot()['job']['state']=='idle'


def test_model_staging_uses_protected_worker_and_separate_cancel(manager, monkeypatch):
    from megalodon import ai_provider
    from megalodon.model_library import CATALOG
    monkeypatch.setattr(ai_provider, '_request', lambda *_a, **_kw: pytest.fail('staging must not invoke Ollama'))
    calls = []
    def execute(identifier=None):
        calls.append(identifier)
        return 'Staging fixture finished without activation.'
    monkeypatch.setattr(manager.model_library, 'execute', execute)
    before = manager.settings.ai
    manager.start({'action':'model_stage_download','catalog_id':CATALOG[0].id})
    manager._thread.join(2)
    assert manager.snapshot()['job']['state'] == 'finished'
    manager.start({'action':'model_library_check'})
    manager._thread.join(2)
    assert calls == [CATALOG[0].id, None]
    manager.start({'action':'model_stage_cancel'})
    assert manager.model_library._stop.is_set()
    assert manager.settings.ai == before
    assert manager.snapshot()['model']['binding_status'] == 'UNBOUND'


def test_selected_tool_directory_is_saved_without_running_tool(manager,private_tmp_path):
    directory = private_tmp_path / 'custom/bin'
    directory.mkdir(parents=True)
    executable = directory / 'zeek'
    executable.write_text('inert')
    executable.chmod(0o700)
    manager.run = lambda *args: pytest.fail('Saving a directory must not run tools')
    manager.start({'action':'tool_directory_set','tool_id':'zeek','directory':str(directory)})
    manager._thread.join(2)
    assert manager.snapshot()['job']['state'] == 'finished'
    assert manager.snapshot()['tool_directories'] == {'zeek':str(directory)}
    manager.start({'action':'tool_directory_set','tool_id':'zeek','directory':''})
    manager._thread.join(2)
    assert manager.snapshot()['tool_directories'] == {}
    with pytest.raises(ValueError):
        manager.start({'action':'tool_directory_set','tool_id':'bash','directory':str(directory)})


def test_background_tools_retry_zeek_after_missing_location(manager,monkeypatch):
    calls = []
    monkeypatch.setattr(manager.background, 'snapshot', lambda: {'enabled':True,'state':'running'})
    manager.sensors = SimpleNamespace(snapshot=lambda:{'zeek':{'state':'needs_setup'}},
                                      stop=lambda:calls.append('stop'),
                                      start=lambda interface:calls.append(('start',interface)))
    manager.start_background_tools()
    assert calls == ['stop', ('start','eth0')]


def test_unsafe_tool_directory_profile_is_not_reported_as_ready(manager):
    from megalodon.tool_locations import profile_path
    path = profile_path(manager.home)
    path.parent.mkdir(parents=True)
    path.write_text('invalid')
    path.chmod(0o644)
    snapshot = manager.snapshot()
    assert snapshot['tool_directories_status'] == 'unavailable'
    assert snapshot['tool_directories'] == {}


def test_qwen_configuration_pins_existing_model_and_restores_background_advice(manager,monkeypatch):
    monkeypatch.setattr(config,'local_qwen_models',lambda:[dict(name='qwen2.5:trusted',digest=AISettings.model_digest)])
    monkeypatch.setattr('megalodon.ai_provider.status',lambda *a,**k:dict(inference_verified=True,state='model_ready'))
    commands=[]
    manager.run=lambda argv,*a:commands.append(argv) or (b'',0)
    manager.start({'action':'qwen_configure'});manager._thread.join(2)
    assert manager.snapshot()['job']['state']=='finished'
    assert manager.companions.ai.enabled and manager.companions.ai.model=='qwen2.5:trusted'
    assert commands[0][:3]==['/usr/bin/pkexec','/bin/sh','-c']
    assert 'OLLAMA_HOST=127.0.0.1:11434' in commands[0][3]
    other=config.SupportConfiguration(manager.settings,home=manager.home)
    assert other.settings.ai.enabled and other.settings.ai.model_digest==AISettings.model_digest


def test_qwen_retry_waits_for_newly_restarted_local_socket(monkeypatch):
    calls=[]
    class Connection:
        def __init__(self,host,port,timeout): assert host=='127.0.0.1' and port==11434
        def request(self,*a):
            calls.append(True)
            if len(calls)==1: raise ConnectionRefusedError()
        def getresponse(self): return SimpleNamespace(status=200,read=lambda size:b'{"models":[]}')
        def close(self): pass
    monkeypatch.setattr(config,'HTTPConnection',Connection)
    monkeypatch.setattr(config.time,'sleep',lambda seconds:None)
    assert config.local_qwen_models()==[] and len(calls)==2


def test_suricata_configuration_is_fixed_passive_cli_and_bounded_interface(manager):
    commands=[]
    manager.run=lambda argv,*a:commands.append(argv) or (b'',0)
    manager.start({'action':'suricata_configure','interface':'eth0'});manager._thread.join(2)
    assert manager.snapshot()['job']['state']=='finished'
    assert commands[0][-2:]==['megalodon-suricata','eth0']
    assert '--runmode single' in commands[0][3] and '--af-packet=$1' in commands[0][3]
    assert 'ExecStart=/usr/bin/suricata' in commands[0][3]
    with pytest.raises(ValueError):
        manager.start({'action':'suricata_configure','interface':'eth0;id'})


@pytest.mark.parametrize('body', [
    {'action':'desktop_notifications','enabled':'true'},
    {'action':'desktop_notifications','enabled':1},
    {'action':'desktop_notifications','enabled':True,'command':'notify-send'},
    {'action':'suricata_rules_stage','interface':'eth0','home_net':'192.168.1.7/24'},
    {'action':'suricata_rules_stage','interface':'eth0;id','home_net':'192.168.1.0/24'},
    {'action':'suricata_rules_stage','interface':'eth0','home_net':'192.168.1.0/24','url':'https://other.invalid'},
    {'action':'suricata_rules_activate','generation':None},
    {'action':'suricata_rules_activate','generation':'A'*32},
    {'action':'suricata_rules_activate','generation':'a'*31},
    {'action':'suricata_rules_activate','generation':'a'*32,'interface':'eth0'},
    {'action':'suricata_rules_check','generation':'a'*32},
    {'action':'suricata_rules_rollback','path':'/tmp/other'},
])
def test_network_defense_rejects_unbounded_or_ambiguous_actions(manager, body):
    with pytest.raises(ValueError):
        manager.start(body)
    assert manager.snapshot()['job']['state'] == 'idle'


@pytest.mark.parametrize('action,args,fields', [
    ('stage',('eth0','192.168.1.0/24'),dict(interface='eth0',home_net='192.168.1.0/24')),
    ('activate',('a'*32,),dict(generation='a'*32)),
    ('check',(),{}), ('rollback',(),{}),
])
def test_rules_actions_dispatch_only_explicit_reviewed_inputs(manager, monkeypatch, action, args, fields):
    calls=[]
    for operation in ('stage','activate','check','rollback'):
        monkeypatch.setattr(manager.suricata_rules, operation,
                            lambda *a, op=operation: calls.append((op,a)) or {'message':'Fixture rule action completed.', 'state':'staged' if op=='stage' else 'active'})
    manager.run=lambda *a:pytest.fail('Rules dispatch must use the rules manager')
    before=dict(manager._settings)
    manager.snapshot()
    assert calls == []
    manager.start(dict(action='suricata_rules_'+action,**fields))
    manager._thread.join(2)
    assert manager.snapshot()['job']['state'] == 'finished'
    assert calls == [(action,args)]
    assert next(row for row in manager.snapshot()['tools'] if row['id']=='suricata')['state']==('staged' if action=='stage' else 'active')
    assert manager._settings == before
    assert not manager.profile.exists(), 'Rule staging must not change the saved active capture interface'


def test_rules_worker_failure_is_not_reported_as_activation(manager, monkeypatch):
    def reject(generation):
        assert generation == 'b'*32
        raise ValueError('The staged generation changed; review it again.')
    monkeypatch.setattr(manager.suricata_rules,'activate',reject)
    manager.start(dict(action='suricata_rules_activate',generation='b'*32))
    manager._thread.join(2)
    status=manager.snapshot()['job']
    assert status['state'] == 'failed'
    assert 'generation changed' in status['message']


@pytest.mark.parametrize('enabled', [False,True])
def test_desktop_preference_requires_explicit_worker_action(manager, monkeypatch, enabled):
    calls=[]
    monkeypatch.setattr(manager.notifications,'configure',lambda **kw:calls.append(kw) or True)
    manager.snapshot()
    assert calls == []
    manager.start(dict(action='desktop_notifications',enabled=enabled))
    manager._thread.join(2)
    assert calls == [dict(enabled=enabled)]
    assert manager.snapshot()['job']['state'] == 'finished'


def test_unavailable_desktop_preference_is_reported_as_failed(manager, monkeypatch):
    monkeypatch.setattr(manager.notifications,'configure',lambda **kw:False)
    manager.start(dict(action='desktop_notifications',enabled=True))
    manager._thread.join(2)
    assert manager.snapshot()['job']['state'] == 'failed'


def test_saved_collector_settings_are_loaded_and_report_watchers_preserved(manager,monkeypatch):
    requested=[]
    monkeypatch.setattr(manager.companions,'request_collection',
                        lambda selected:requested.append(selected) or {'nmap':'queued'})
    before=manager.companions.config.watch_nmap_xml
    manager.start({'action':'nmap_configure','nmap_target':'192.168.2.22'})
    manager._thread.join(2)
    assert manager.snapshot()['job']['state']=='finished'
    assert manager.companions.config.nmap_target=='192.168.2.22/32'
    assert manager.companions.config.watch_nmap_xml==before
    assert requested==[{'nmap'}]
    assert os.stat(manager.profile).st_mode & 0o777 == 0o600
    other=config.SupportConfiguration(manager.settings, CompanionAutomation(local_default_config(manager.home),AISettings()),home=manager.home)
    assert other.companions.config.nmap_target=='192.168.2.22/32'


def test_failed_profile_write_does_not_change_active_collector(manager,monkeypatch):
    original = manager.companions.config
    def fail_save(*args,**changes):
        raise OSError('test-only write failure')
    monkeypatch.setattr(manager,'_save',fail_save)
    manager.start({'action':'nmap_configure','nmap_target':'192.168.2.22'})
    manager._thread.join(2)
    assert manager.snapshot()['job']['state']=='failed'
    assert manager.companions.config==original
    assert manager.snapshot()['settings']['nmap_target']=='127.0.0.1/32'
    assert manager._configured==set()
    assert manager.companions._requested==set()


def test_active_scan_prevents_scope_change(manager):
    manager.companions._active.add('nmap')
    manager.start({'action':'nmap_configure','nmap_target':'10.1.1.1'})
    manager._thread.join(2)
    assert manager.snapshot()['job']['state']=='failed'
    assert manager.companions.config.nmap_target=='127.0.0.1/32'
    assert not manager.profile.exists()


def test_scan_folder_symlink_is_rejected(manager,tmp_path):
    (manager.home/'Downloads').symlink_to(tmp_path,target_is_directory=True)
    manager.start({'action':'clamav_configure','scan_folder':'Downloads'})
    manager._thread.join(2)
    assert manager.snapshot()['job']['state']=='failed'
    assert not manager.companions.config.clamav_paths


def test_permissions_only_target_packaged_dumpcap(manager):
    calls=[]
    manager.run=lambda argv,*a:calls.append(argv) or (b'',0)
    manager.start({'action':'capture_permissions','interface':'eth0'})
    manager._thread.join(2)
    assert manager.snapshot()['job']['state']=='finished'
    assert calls==[['/usr/bin/pkexec','/bin/sh','-c',config.PERMISSION_SCRIPT],['/usr/bin/dumpcap','-i','eth0','-L']]
    assert 'PKEXEC_UID' in config.PERMISSION_SCRIPT
    assert 'cap_net_raw,cap_net_admin=ep /usr/bin/dumpcap' in config.PERMISSION_SCRIPT
    assert 'dpkg-query -S /usr/bin/dumpcap' in config.PERMISSION_SCRIPT
    assert 'python' not in config.PERMISSION_SCRIPT and '777' not in config.PERMISSION_SCRIPT
    assert 'sudoers' not in config.PERMISSION_SCRIPT and 'chmod +s' not in config.PERMISSION_SCRIPT


def test_signature_update_uses_the_pinned_pkexec(manager):
    calls=[]
    manager.run=lambda argv,*a:calls.append(argv) or (b'',0)
    manager.start({'action':'signature_update'})
    manager._thread.join(2)
    assert manager.snapshot()['job']['state']=='finished'
    # A PATH lookup could select a user-writable pkexec that fakes the prompt.
    assert calls[0]==['/usr/bin/pkexec','/usr/bin/systemctl','start','clamav-freshclam.service']


@pytest.mark.parametrize('script',[config.PERMISSION_SCRIPT,support_services.QWEN_LOCAL_SCRIPT,support_services.SURICATA_SCRIPT],ids=['permission','qwen','suricata'])
def test_root_script_guards_are_enforced_by_set_e(script, tmp_path):
    # set -e ignores a failure before the final && of a list, so a guard
    # written as "[ A ] && [ B ]" would let a failed A continue as root.
    import re
    guards=[line for line in script.splitlines() if re.match(r'\s*\[ .*\] && ',line)]
    assert guards==[]
    shell='/bin/sh'
    if not os.path.exists(shell):
        pytest.skip('POSIX shell unavailable')
    probe=tmp_path/'probe.sh'
    probe.write_text('set -eu\n[ -e /nonexistent-megalodon ] && [ -e / ]\necho REACHED\n')
    assert subprocess.run([shell,str(probe)],capture_output=True,text=True).stdout=='REACHED\n'


def test_cancelled_authorization_is_not_success(manager):
    manager.run=lambda *a:(b'',126)
    manager.start({'action':'capture_permissions','interface':'eth0'})
    manager._thread.join(2)
    assert manager.snapshot()['job']['state']=='failed'
    assert manager.snapshot()['tools'][0]['state']=='needs_setup'


def test_managed_wireshark_is_bounded_and_stops_only_own_unit(manager):
    calls=[]
    def run(argv,*a):
        calls.append(argv)
        return b'',3 if 'is-active' in argv else 0
    manager.run=run
    manager.start({'action':'wireshark_open','interface':'eth0'})
    manager._thread.join(2)
    command=calls[-1]
    assert command[:4]==['systemd-run','--user','--collect','--unit=megalodon-wireshark-capture.service']
    assert '-k' in command and 'duration:900' in command and '50000' in command
    assert 'pkexec' not in command
    from megalodon import wireshark_profile
    profile=manager.home/'.config/wireshark/profiles/MEGALODON'
    assert {p.name:p.read_bytes() for p in profile.iterdir()}==wireshark_profile.files()
    assert all(p.stat().st_mode&0o777==0o600 for p in profile.iterdir())
    manager.start({'action':'wireshark_stop'})
    manager._thread.join(2)
    assert calls[-1]==['systemctl','--user','stop','megalodon-wireshark-capture.service']


def test_saved_capture_desktop_action_uses_fixed_profile_without_capture(manager, monkeypatch):
    from megalodon import wireshark_profile

    calls = []
    def run(argv, *_):
        calls.append(argv)
        return b'', 3 if 'is-active' in argv else 0

    config_directory = manager.home / '.config/wireshark'
    profile = config_directory / 'profiles/MEGALODON'
    profile.mkdir(parents=True, mode=0o700)
    # Exercise the real worker and writes with a synthetic package probe.
    # Managed installation ancestry has its own integration checks.
    monkeypatch.setattr(config, '_owned_directory', lambda *_a, **_kw: None)
    monkeypatch.setattr(config, '_wireshark_installed', lambda: True)
    monkeypatch.setattr(manager, '_save', lambda **_kw: pytest.fail('desktop review saved settings'))
    monkeypatch.setattr(manager.capture, 'start', lambda *_: pytest.fail('desktop review started capture'))
    manager.run = run

    settings = manager.snapshot()['settings']
    assert calls == []
    manager.start({'action': 'wireshark_inspect'})
    manager._thread.join(2)
    snapshot = manager.snapshot()
    assert snapshot['job']['state'] == 'finished'
    assert 'File → Open' in snapshot['job']['message']
    assert snapshot['settings'] == settings
    unit = 'megalodon-wireshark-capture.service'
    assert calls == [
        ['systemctl', '--user', 'is-active', '--quiet', unit],
        ['systemd-run', '--user', '--collect', '--unit='+unit, '--property=Type=exec', '--',
         '/usr/bin/wireshark', '-P', f'persconf:{config_directory}', '-C', 'MEGALODON',
         '-n', '-o', 'gui.update.enabled:FALSE'],
    ]
    assert {item.name: item.read_bytes() for item in profile.iterdir()} == wireshark_profile.files()


def test_saved_capture_desktop_action_refuses_missing_package_and_stage0(manager, monkeypatch):
    from megalodon import execution_boundary

    manager.run = lambda *_: pytest.fail('unexpected subprocess')
    monkeypatch.setattr(config, '_owned_directory', lambda *_a, **_kw: pytest.fail('unexpected write'))
    monkeypatch.setattr(config, '_wireshark_installed', lambda: False)
    with pytest.raises(ValueError, match='Install the Wireshark desktop package'):
        manager._gui('inspect')
    monkeypatch.setattr(execution_boundary, '_stage0_selected', True)
    monkeypatch.setattr(config, '_wireshark_installed', lambda: pytest.fail('unexpected probe'))
    with pytest.raises(execution_boundary.Stage0Denied):
        manager._gui('inspect')


def test_managed_wireshark_profile_upgrades_keeps_owner_views_and_refuses_edits(manager):
    from megalodon import wireshark_profile
    calls=[]
    def run(argv,*a):
        calls.append(argv)
        return b'',3 if 'is-active' in argv else 0
    manager.run=run
    profile=manager.home/'.config/wireshark/profiles/MEGALODON'
    profile.mkdir(parents=True,mode=0o700)
    (profile/'preferences').write_bytes(wireshark_profile.LEGACY_PREFERENCES);(profile/'preferences').chmod(0o600)
    (profile/'colorfilters').write_bytes(b'@Mine@ip@[0,0,0][65535,65535,65535]\n');(profile/'colorfilters').chmod(0o600)
    manager.start({'action':'wireshark_open','interface':'eth0'});manager._thread.join(2)
    assert calls[-1][0]=='systemd-run'
    assert (profile/'preferences').read_bytes()==wireshark_profile.PREFERENCES
    assert (profile/'colorfilters').read_bytes()==b'@Mine@ip@[0,0,0][65535,65535,65535]\n'
    assert (profile/'dfilters').read_bytes()==wireshark_profile.files()['dfilters']
    (profile/'preferences').write_bytes(wireshark_profile.PREFERENCES+b'capture.prom_mode: TRUE\n')
    launches=len([c for c in calls if c[0]=='systemd-run'])
    manager.start({'action':'wireshark_open','interface':'eth0'});manager._thread.join(2)
    assert len([c for c in calls if c[0]=='systemd-run'])==launches
    assert b'prom_mode: TRUE' in (profile/'preferences').read_bytes()


def test_wireshark_profile_text_is_fixed_and_well_formed():
    from megalodon import wireshark_profile
    files=wireshark_profile.files()
    assert set(files)=={'preferences','colorfilters','dfilters','dfilter_buttons'}
    assert files['preferences'].startswith(wireshark_profile.LEGACY_PREFERENCES) and len(files['preferences'])<4096
    rules=files['colorfilters'].decode().splitlines()[1:]
    assert len(rules)==len(wireshark_profile.VIEWS)
    for rule,(label,expression,_) in zip(rules,wireshark_profile.VIEWS,strict=True):
        assert rule.startswith(f'@{label}@{expression}@[') and rule.count('@')==3 and rule.endswith(']')
    # Wireshark's file format puts background before foreground.
    assert rules[4].endswith('@[56540,61680,65535][0,0,0]')
    assert rules[5].endswith('@[32896,8224,8224][65535,65535,65535]')
    assert all(line.startswith('"MEGALODON ') for line in files['dfilters'].decode().splitlines())
    assert all(line.count('","')==3 for line in files['dfilter_buttons'].decode().splitlines()[1:])
    # No payload, name or address field: every view survives the 256-byte snapshot.
    text=b''.join(files.values())
    assert not any(word in text for word in (b'http', b'qry.name', b'server_name', b'ja3', b'ja4', b'ip.addr'))


def test_managed_wireshark_repairs_only_the_unedited_legacy_palette(manager, monkeypatch):
    from hashlib import sha256

    from megalodon import wireshark_profile

    profile = manager.home / '.config/wireshark/profiles/MEGALODON'
    profile.mkdir(parents=True, mode=0o700)
    # This test exercises file selection and writing, independent of the
    # installation ancestry checks that other integration tests cover.
    monkeypatch.setattr(manager, '_paths', lambda: None)
    monkeypatch.setattr(config, '_owned_directory', lambda *args, **kwargs: None)
    manager.run = lambda argv, *_: (b'', 3 if 'is-active' in argv else 0)

    fixed = wireshark_profile.files()['colorfilters']
    lines = fixed.splitlines(keepends=True)
    legacy = lines[0] + b''.join(
        rule + b'[' + foreground + b'[' + background + b'\n'
        for rule, background, foreground in
        (line.rstrip(b'\n').rsplit(b'[', 2) for line in lines[1:])
    )
    assert sha256(legacy).hexdigest() == wireshark_profile.LEGACY_COLORFILTERS_SHA256

    path = profile / 'colorfilters'
    path.write_bytes(legacy)
    manager._gui('open', 'eth0')
    assert path.read_bytes() == fixed
    assert path.stat().st_mode & 0o777 == 0o600

    edited = legacy + b'@Mine@ip@[65535,65535,65535][0,0,0]\n'
    path.write_bytes(edited)
    manager._gui('open', 'eth0')
    assert path.read_bytes() == edited

    path.unlink()
    target = profile / 'manual-rules'
    target.write_bytes(legacy)
    path.symlink_to(target)
    manager._gui('open', 'eth0')
    assert path.is_symlink() and target.read_bytes() == legacy


def test_capture_stop_remains_available_while_setup_is_busy(manager,monkeypatch):
    stopped=[]
    monkeypatch.setattr(manager.capture,'stop',lambda:stopped.append(True))
    manager._job['state']='running'
    manager.start({'action':'capture_stop'})
    assert stopped==[True]
    assert manager.snapshot()['job']['state']=='running'


@pytest.fixture
def endpoint(manager,monkeypatch):
    calls=[]
    monkeypatch.setattr(manager,'start',lambda request:calls.append(request) or manager.snapshot())
    yield from _serve_config(manager, calls, ThreadingHTTPServer)


def _serve_config(manager, calls, server_type):
    handler=type('ConfigurationHandler',(dashboard.DashboardHandler,),{'support_config':manager})
    server=server_type(('127.0.0.1',0),handler)
    thread=Thread(target=server.serve_forever,kwargs={'poll_interval':.01},daemon=True)
    thread.start()
    try:
        yield server,manager,calls,handler
    finally:
        server.shutdown();server.server_close();thread.join(2)


def request(endpoint,method='POST',body=b'{"action":"qwen_check"}',extra=(),omit=(),path='/api/support-config'):
    server,manager,_,_=endpoint
    origin=f'http://127.0.0.1:{server.server_port}'
    values=[('Host',origin[7:]),('Origin',origin),('Content-Type','application/json'),
            ('Content-Length',str(len(body))),('X-Megalodon-Check','1'),('X-Megalodon-Config-Token',manager.token)]
    client=HTTPConnection('127.0.0.1',server.server_port,timeout=3)
    try:
        client.putrequest(method,path,skip_host=True,skip_accept_encoding=True)
        for key,value in values:
            if key not in omit:client.putheader(key,value)
        for key,value in extra:client.putheader(key,value)
        client.endheaders(body)
        response=client.getresponse()
        return response.status,json.loads(response.read())
    finally:client.close()


def test_get_is_read_only_and_action_requires_no_installer_token(endpoint):
    code,value=request(endpoint,method='GET',body=b'')
    assert code==200 and value['token']==endpoint[1].token and endpoint[2]==[]
    assert request(endpoint)[0]==202 and endpoint[2]==[{'action':'qwen_check'}]
    assert endpoint[3].install_operator_token is None


@pytest.mark.parametrize('value', [
    dict(action='desktop_notifications',enabled=True), dict(action='wireshark_inspect'),
    dict(action='suricata_rules_stage',interface='eth0',home_net='192.168.1.0/24'),
    dict(action='suricata_rules_activate',generation='a'*32),
    dict(action='suricata_rules_check'), dict(action='suricata_rules_rollback'),
])
def test_network_defense_http_actions_require_operator_token_and_origin(endpoint, value):
    body=json.dumps(value).encode()
    assert request(endpoint,body=body,omit=('X-Megalodon-Config-Token',))[0] == 403
    assert request(endpoint,body=body,extra=(('Origin','http://evil.invalid'),),omit=('Origin',))[0] == 403
    assert endpoint[2] == []
    assert request(endpoint,body=body)[0] == 202
    assert endpoint[2] == [value]


def test_network_defense_status_get_does_not_run_rules_or_deliver_notifications(endpoint, monkeypatch):
    manager=endpoint[1]
    for operation in ('stage','activate','check','rollback'):
        monkeypatch.setattr(manager.suricata_rules,operation,
                            lambda *a:pytest.fail('GET must not invoke privileged rules operations'))
    monkeypatch.setattr(manager.notifications,'configure',lambda **kw:pytest.fail('GET must not change notifications'))
    manager.run=lambda *a:pytest.fail('GET must not run commands')
    assert request(endpoint,method='GET',body=b'')[0] == 200
    assert endpoint[2] == []


@pytest.mark.parametrize('action', ['model_stage_download','model_library_check','model_library_reuse','model_stage_cancel','model_test','model_test_cancel','startup_check','startup_enable','startup_disable','startup_services'])
def test_model_library_http_actions_require_existing_operator_token_and_origin(endpoint, action):
    from megalodon.model_library import CATALOG
    value = dict(action=action)
    if action == 'model_stage_download': value['catalog_id'] = CATALOG[0].id
    if action == 'model_library_reuse': value.update(store_id='user',model='qwen2.5:7b',model_digest='a'*64,verification_profile='standard')
    body = json.dumps(value).encode()
    assert request(endpoint,body=body,omit=('X-Megalodon-Config-Token',))[0] == 403
    assert request(endpoint,body=body,extra=(('Origin','http://evil.invalid'),),omit=('Origin',))[0] == 403
    assert endpoint[2] == []
    assert request(endpoint,body=body)[0] == 202
    assert endpoint[2] == [value]


def test_existing_file_check_uses_saved_identity_and_never_contacts_provider(manager, monkeypatch):
    from megalodon import ai_provider, tool_locations
    manager.settings=replace(manager.settings, ai=AISettings(enabled=True,model='qwen2.5:7b',model_digest='b'*64))
    before=manager.settings
    monkeypatch.setattr(ai_provider, '_request', lambda *_a,**_kw:pytest.fail('offline check contacted provider'))
    monkeypatch.setattr(tool_locations, 'trusted_executable', lambda folder,name:folder=='/usr/local/bin' and name=='ollama')
    calls=[]
    monkeypatch.setattr(manager.model_library, 'reuse', lambda *args,**kw:calls.append((args,kw)) or 'Existing-file fixture verified.')
    request=dict(action='model_library_reuse',store_id='user',model='qwen2.5:7b',model_digest='b'*64,verification_profile='standard')
    manager.start({**request,'model_digest':'c'*64});manager._thread.join(2)
    assert manager.snapshot()['job']['state']=='failed' and calls==[]
    manager.start(request);manager._thread.join(2)
    assert manager.snapshot()['job']['state']=='finished'
    assert calls==[(('user','qwen2.5:7b','b'*64,Path('/usr/local/bin/ollama')),{'profile':'standard'})]
    assert manager.settings==before
    assert manager.snapshot()['model']['binding_status']=='UNBOUND'


@pytest.fixture
def model_endpoint(manager):
    # The extended run also exercises the product server's peer and connection checks.
    server = dashboard.ThreadingHTTPServer if os.getenv('MEGALODON_TEST_HUD_LOAD') in ('1', 'soak') else ThreadingHTTPServer
    yield from _serve_config(manager, [], server)


def test_hud_refresh_and_cancel_during_slow_model_test(model_endpoint, monkeypatch):
    """Use real loopback requests and the Setup worker, with a delayed synthetic reply."""
    if os.getenv('MEGALODON_TEST_HUD_LOAD') != 'soak':
        _refresh_and_cancel(model_endpoint, monkeypatch)
        return

    # Reuse one Linux server and manager. Never change process limits or allocator settings here.
    from time import monotonic, sleep

    if sys.platform != 'linux' or not Path('/proc/self/status').is_file():
        pytest.skip('HUD soak metrics require Linux procfs')
    start = monotonic()
    for cycle in range(1, 26):
        sleep(max(0, start + 4 * (cycle - 1) - monotonic()))
        with monkeypatch.context() as patch:
            _refresh_and_cancel(model_endpoint, patch)
        sleep(0.05)
        fields = {}
        for line in Path('/proc/self/status').read_text().splitlines():
            key, _, value = line.partition(':')
            if key in ('VmRSS', 'VmSize', 'VmPeak', 'VmHWM', 'Threads'):
                fields[key] = int(value.split()[0])
        print(f'HUD cycle={cycle} seconds={monotonic() - start:.2f} '
              f'rss_kib={fields["VmRSS"]} virtual_kib={fields["VmSize"]} '
              f'peak_rss_kib={fields["VmHWM"]} peak_virtual_kib={fields["VmPeak"]} '
              f'threads={fields["Threads"]} fds={len(os.listdir("/proc/self/fd"))}', flush=True)


def _refresh_and_cancel(model_endpoint, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    from time import perf_counter

    endpoint = model_endpoint
    _, manager, _, _ = endpoint
    extended = isinstance(endpoint[0], dashboard.ThreadingHTTPServer)
    reads = 150 if extended else 6
    manager.settings = replace(manager.settings, ai=AISettings(
        enabled=True, model='qwen3:4b', model_digest='b' * 64))
    # Keep background review work out of the measured request path.
    for name in ('_hardening_snapshot', '_gateway_snapshot', '_persistence_snapshot',
                 '_process_snapshot', '_tripwires_snapshot'):
        monkeypatch.setattr(manager, name, dict)
    entered, release = Event(), Event()
    calls = []

    def delayed_reply(settings, *, cancel_event):
        calls.append(cancel_event)
        entered.set()
        if not release.wait(15):
            raise TimeoutError('test did not release the simulated reply')

    monkeypatch.setattr('megalodon.ai_provider.test_selected_model', delayed_reply)
    start = b'{"action":"model_test"}'

    def refresh():
        elapsed = []
        for _ in range(reads):
            started = perf_counter()
            status, view = request(endpoint, method='GET', body=b'')
            elapsed.append((perf_counter() - started) * 1000)
            assert status == 200
            assert view['job']['state'] == 'running'
            model = view['model']
            assert model['response_test']['state'] == 'running'
            assert model['binding_status'] == 'UNBOUND'
            assert model['inference_verified'] is False
        return elapsed

    try:
        assert request(endpoint, body=start)[0] == 202
        assert entered.wait(3)
        with ThreadPoolExecutor(max_workers=2) as pool:
            readers = [pool.submit(refresh) for _ in range(2)]
            times = sorted(ms for reader in readers for ms in reader.result(timeout=10))
        if extended:
            print(f'HUD refreshes={len(times)} p50_ms={times[len(times) // 2 - 1]:.2f} '
                  f'p95_ms={times[len(times) * 95 // 100 - 1]:.2f} max_ms={times[-1]:.2f}')
        assert request(endpoint, body=start)[0] == 409
        assert len(calls) == 1 and not calls[0].is_set()
        assert request(endpoint, body=b'{"action":"model_test_cancel"}')[0] == 202
        assert calls[0].is_set()
    finally:
        release.set()
        if manager._thread is not None:
            manager._thread.join(3)

    # The provider returned normally after cancellation. Cancellation must win.
    assert not manager._thread.is_alive()
    status, view = request(endpoint, method='GET', body=b'')
    assert status == 200
    result = view['model']['response_test']
    assert (result['state'], result['error_code']) == ('cancelled', 'REQUEST_CANCELLED')
    assert view['model']['binding_status'] == 'UNBOUND'
    assert view['model']['inference_verified'] is False
    assert len(calls) == 1


def test_model_test_worker_is_explicit_and_does_not_enable_live_analysis(manager,monkeypatch):
    from megalodon.config import AISettings
    manager.settings=replace(manager.settings,ai=AISettings(enabled=True,model='qwen3:4b',model_digest='b'*64))
    calls=[]
    monkeypatch.setattr('megalodon.ai_provider.test_selected_model',lambda settings,**kw:calls.append(settings.model))
    assert manager.snapshot()['model']['response_test']['state']=='idle' and calls==[]
    manager.start({'action':'model_test'});manager._thread.join(2)
    snapshot=manager.snapshot()
    assert calls==['qwen3:4b'] and snapshot['job']['state']=='finished'
    assert snapshot['model']['response_test']['state']=='passed'
    assert snapshot['model']['binding_status']=='UNBOUND' and snapshot['model']['inference_verified'] is False
    assert manager.model_lifecycle._thread is None
    manager.start({'action':'model_test_cancel'})
    assert calls==['qwen3:4b']


@pytest.mark.parametrize('extra,omit,code',[
    ((),('X-Megalodon-Config-Token',),403),
    ((('X-Megalodon-Config-Token','x'*32),),(),403),
    ((('Origin','http://evil.invalid'),),('Origin',),403),
    ((('Content-Type','text/plain'),),('Content-Type',),403),
    ((('Transfer-Encoding','chunked'),),(),403),
    ((('Content-Encoding','gzip'),),(),403),
    ((('Content-Length','22'),),(),400),
    ((('Content-Length','9999'),),('Content-Length',),400),
    ((('Host','evil.invalid'),),('Host',),400),
])
def test_http_ambiguous_requests_cannot_configure(endpoint,extra,omit,code):
    assert request(endpoint,extra=extra,omit=omit)[0]==code
    assert endpoint[2]==[]


@pytest.mark.parametrize('body',[b'{"action":"qwen_check","action":"capture_stop"}',b'{"action":"qwen_check","command":"id"}',b'null',b'\xff'])
def test_duplicate_and_unknown_body_rejected(endpoint,body):
    assert request(endpoint,body=body)[0]==400 and endpoint[2]==[]


def test_deeply_nested_body_is_refused_with_a_response(endpoint):
    code,value=request(endpoint,body=b'['*1024+b']'*1024)
    assert code==400 and value=={'error':'unsupported configuration request'} and endpoint[2]==[]


def test_alias_optional_signin_and_non_root_gates(endpoint,monkeypatch):
    assert request(endpoint,path='/api/support-config?x=1')[0]==405
    assert request(endpoint,method='GET',path='/api/support-config?x=1',body=b'')[0]==400
    assert request(endpoint,method='GET',omit=('X-Megalodon-Check',),body=b'')[0]==403
    endpoint[3].http_read_password='test-only'
    assert request(endpoint)[0]==401
    endpoint[3].http_read_password=None
    monkeypatch.setattr(dashboard,'_tool_management_user',lambda:False)
    assert request(endpoint)[0]==403
    assert endpoint[2]==[]


def field_row():
    fields={'frame.time_epoch':'1788710400.123456','ip.src':'192.0.2.10','ip.dst':'198.51.100.20',
            'ip.proto':'6','tcp.srcport':'40000','tcp.dstport':'443','tcp.flags':'0x0012','frame.len':'60'}
    return '\t'.join(fields.get(key,'') for key in FIELDS)


def test_controlled_capture_feeds_qualified_existing_chart_reader(manager):
    commands=[]
    def spawn(argv,**kwargs):
        commands.append(argv)
        code = 'pass' if argv[0].endswith('dumpcap') else 'print('+repr(field_row())+')\nprint("invalid")'
        return subprocess.Popen([sys.executable,'-c',code],**kwargs)
    reader=dashboard.UnconfiguredDashboardReader(manager.settings.db_path)
    ready=[]
    capture=ManagedCapture(manager.settings,manager.home,on_ready=lambda:ready.append(True),popen=spawn)
    capture.start('eth0')
    capture._thread.join(5)
    value=capture.snapshot()
    assert value['state']=='stopped',value
    assert (value['received'],value['accepted'],value['skipped'])==(2,1,1)
    projection=reader.traffic()
    assert projection['status']=='available' and len(projection['events'])==1
    assert projection['events'][0]['protocol']=='TCP'
    assert reader.ingestion_runs()[0]['source']=='jsonl'
    assert ready==[True]
    # One protocol-table probe precedes capture; this stand-in TShark has no usable
    # table, so dissection is left unrestricted and the two commands are unchanged.
    assert commands[0]==['/usr/bin/tshark','-G','protocols'] and value['dissection']=='full'
    commands=commands[1:]
    assert commands==list(capture_commands('eth0'))
    assert commands[0][-2:]==['-w','-'] and commands[1][3:5]==['-r','-']
    assert value['dropped'] is None and 'no drop count' in value['message']
    assert not list(manager.home.rglob('*.pcap*'))


def test_capture_restricts_proven_dissection_and_reports_dumpcap_drops(manager, private_tmp_path):
    from megalodon.evidence_storage import EvidenceStorage, GIB, ManagedDashboardReader
    from megalodon.offline import dissection
    table=''.join(f'N\tS\t{name}\tT\n' for name in (*dissection.REQUIRED,*dissection.CARRIERS))
    rows=''.join('1795489200.0\t192.0.2.10\n' for _ in dissection.probe_frames())
    summary="Packets captured: 3\nPackets received/dropped on interface 'eth0': 3/2 (pcap:2/dumpcap:0/flushed:0/ps_ifdrop:0) (60.0%)\n"
    commands=[]
    def spawn(argv,**kwargs):
        commands.append(argv)
        if argv[0].endswith('dumpcap'):
            code='import sys;sys.stderr.write('+repr(summary)+')'
        elif '-G' in argv:
            code='import sys;sys.stdout.write('+repr(table)+')'
        elif '-l' not in argv:  # the two probe decodes read the built-in capture from stdin
            code='import sys;sys.stdin.buffer.read();sys.stdout.write('+repr(rows)+')'
        else:
            code='print('+repr(field_row())+')'
        return subprocess.Popen([sys.executable,'-c',code],**kwargs)
    capture=ManagedCapture(manager.settings,manager.home,popen=spawn)
    evidence = EvidenceStorage(manager.settings, home=private_tmp_path)
    try:
        preview = evidence.preview(dict(profile='home', retention_days=14, cap_bytes=GIB))
        evidence.apply(preview['preview_id'])
        capture.evidence = evidence
        capture.start('eth0');capture._thread.join(10)
        projected = ManagedDashboardReader(evidence).traffic()['capture']
        assert (projected['producer'],projected['interface'],projected['dropped'])==('tshark','eth0',2)
    finally:
        capture.stop()
        evidence.close()
    value=capture.snapshot()
    assert value['state']=='stopped',value
    assert value['dissection']=='restricted' and (value['interface_received'],value['dropped'])==(3,2)
    assert '2 of 3 packets dropped' in value['message'] and 'pcap:' not in str(value)
    assert [c[1] for c in commands[:3]]==['-G','-n','-n'] and commands[2][-2]=='--only-protocols'
    assert commands[3:]==list(capture_commands('eth0',protocols=capture.protocols))
    assert commands[4][-2:]==['--only-protocols',','.join(capture.protocols)]
    assert set(dissection.REQUIRED)<=set(capture.protocols)


def test_failed_capture_marks_receipt_and_cleans_up(manager):
    def spawn(argv,**kwargs):
        return subprocess.Popen([sys.executable,'-c','raise SystemExit(1)'],**kwargs)
    capture=ManagedCapture(manager.settings,manager.home,popen=spawn)
    capture.start('eth0');capture._thread.join(5)
    assert capture.snapshot()['state']=='failed'
    reader=dashboard.UnconfiguredDashboardReader(manager.settings.db_path)
    assert reader.ingestion_runs()[0]['failure_code']=='CAPTURE_ERROR'


@pytest.mark.parametrize('message', [
    "dumpcap: You don't have permission to capture on that device (Operation not permitted)",
    'dumpcap: Permission denied',
])
def test_capture_permission_failure_is_actionable_without_exposing_stderr(manager, message):
    def spawn(argv, **kwargs):
        code = ('import sys;sys.stderr.write('+repr(message+' private-helper-detail')+');raise SystemExit(1)'
                if argv[0].endswith('dumpcap') else 'pass')
        return subprocess.Popen([sys.executable, '-c', code], **kwargs)
    capture = ManagedCapture(manager.settings, manager.home, popen=spawn)
    capture.start('eth0'); capture._thread.join(5)
    state = capture.snapshot()
    assert state['state'] == 'failed'
    assert state['failure_reason'] == 'permission_required'
    assert 'Configure capture access' in state['message']
    assert 'administrator prompt on this computer' in state['message']
    assert 'private-helper-detail' not in str(state)
    reader = dashboard.UnconfiguredDashboardReader(manager.settings.db_path)
    assert reader.ingestion_runs()[0]['failure_code'] == 'CAPTURE_ERROR'


def test_helper_execution_permission_failure_is_distinct_from_storage_denial(manager):
    def deny_helper(argv, **kwargs):
        raise PermissionError('private-helper-path')
    capture = ManagedCapture(manager.settings, manager.home, popen=deny_helper)
    capture.start('eth0'); capture._thread.join(5)
    assert capture.snapshot()['failure_reason'] == 'permission_required'
    assert 'private-helper-path' not in str(capture.snapshot())


def test_unrelated_capture_tool_failure_never_claims_permission_denial(manager):
    def spawn(argv, **kwargs):
        # A successful helper's diagnostic text cannot blame permissions for
        # the decoder's separate failure.
        code = "import sys;sys.stderr.write('permission denied in an unrelated note')" if argv[0].endswith('dumpcap') else 'raise SystemExit(1)'
        return subprocess.Popen([sys.executable, '-c', code], **kwargs)
    capture = ManagedCapture(manager.settings, manager.home, popen=spawn)
    capture.start('eth0'); capture._thread.join(5)
    assert capture.snapshot()['state'] == 'failed'
    assert capture.snapshot()['failure_reason'] is None


def test_large_helper_stderr_does_not_block_capture_shutdown(manager):
    def spawn(argv, **kwargs):
        code = "import sys;sys.stderr.write('x'*131072);raise SystemExit(1)" if argv[0].endswith('dumpcap') else 'import sys;sys.stdin.buffer.read()'
        return subprocess.Popen([sys.executable, '-c', code], **kwargs)
    capture = ManagedCapture(manager.settings, manager.home, popen=spawn)
    capture.start('eth0'); capture._thread.join(5)
    assert not capture._thread.is_alive()
    assert capture.snapshot()['state'] == 'failed'
    assert capture.snapshot()['failure_reason'] is None


def test_capture_storage_limit_is_actionable_and_preserves_failure_receipt(manager,monkeypatch):
    from megalodon import managed_capture
    from megalodon.storage import StorageCapacityError
    def full(*args,**kwargs):
        raise StorageCapacityError('STORAGE_CAPACITY:HIGH_WATER')
    monkeypatch.setattr(managed_capture.BufferedRecording,'process',full)
    def spawn(argv,**kwargs):
        code='pass' if argv[0].endswith('dumpcap') else 'print('+repr(field_row())+')'
        return subprocess.Popen([sys.executable,'-c',code],**kwargs)
    capture=ManagedCapture(manager.settings,manager.home,popen=spawn)
    capture.start('eth0');capture._thread.join(5)
    assert capture.snapshot()['state']=='failed'
    assert capture.snapshot()['message'].startswith('Packet storage limit reached.')
    reader=dashboard.UnconfiguredDashboardReader(manager.settings.db_path)
    assert reader.ingestion_runs()[0]['failure_code']=='CAPTURE_ERROR'


def test_capture_receipt_survives_signal_refused_for_exited_helper(manager,monkeypatch):
    # macOS refuses (EPERM) to signal a process group whose only member has
    # exited but is not yet reaped; Linux accepts it. Simulate that refusal.
    from megalodon import managed_capture
    from megalodon.storage import StorageCapacityError
    def full(*args,**kwargs):
        raise StorageCapacityError('STORAGE_CAPACITY:HIGH_WATER')
    monkeypatch.setattr(managed_capture.BufferedRecording,'process',full)
    helpers={}
    def spawn(argv,**kwargs):
        code='pass' if argv[0].endswith('dumpcap') else 'print('+repr(field_row())+')'
        process=subprocess.Popen([sys.executable,'-c',code],**kwargs)
        helpers[process.pid]=process
        return process
    def refused(pid,sig):
        helpers[pid].wait(timeout=5)
        raise PermissionError('Operation not permitted')
    monkeypatch.setattr(managed_capture.os,'killpg',refused)
    capture=ManagedCapture(manager.settings,manager.home,popen=spawn)
    capture.start('eth0');capture._thread.join(5)
    assert not capture._thread.is_alive()
    assert capture.snapshot()['message'].startswith('Packet storage limit reached.')
    run=dashboard.UnconfiguredDashboardReader(manager.settings.db_path).ingestion_runs()[0]
    assert run['failure_code']=='CAPTURE_ERROR'


def test_reordered_capture_row_is_rejected_without_stopping_live_feed(manager):
    rows=[field_row(),field_row().replace('1788710400.123456','1788710399.123456'),field_row().replace('1788710400.123456','1788710401.123456')]
    def spawn(argv,**kwargs):
        code='pass' if argv[0].endswith('dumpcap') else '\n'.join('print('+repr(row)+')' for row in rows)
        return subprocess.Popen([sys.executable,'-c',code],**kwargs)
    capture=ManagedCapture(manager.settings,manager.home,popen=spawn)
    capture.start('eth0');capture._thread.join(5)
    value=capture.snapshot()
    assert value['state']=='stopped'
    assert (value['accepted'],value['skipped'],value['timestamp_rejected'])==(2,1,1)
    reader=dashboard.UnconfiguredDashboardReader(manager.settings.db_path)
    assert reader.ingestion_runs()[0]['processed_count']==2


def test_dns_capture_skips_an_oversized_answer_row_and_keeps_running(manager):
    # With DNS names on, a response row lists every address it carries. One longer than the
    # bound is dropped and counted; without names the same row would stop the session.
    from megalodon.offline.tshark import DNS_NAME_FIELDS, DNS_ROW_BYTES
    settings=replace(manager.settings,threat=replace(manager.settings.threat,dns_names=True))
    def dns_row(epoch,answers):
        return field_row().replace('1788710400.123456',epoch)+'\t'+'\t'.join(('1','',answers,''))
    huge=','.join(f'8.8.{i//250}.{i%250+1}' for i in range(DNS_ROW_BYTES//8))
    rows=[dns_row('1788710400.1',huge),dns_row('1788710400.2','8.8.100.7'),field_row().replace('1788710400.123456','1788710400.3')+'\t'*len(DNS_NAME_FIELDS)]
    def spawn(argv,**kwargs):
        code='pass' if argv[0].endswith('dumpcap') else '\n'.join('print('+repr(row)+')' for row in rows)
        return subprocess.Popen([sys.executable,'-c',code],**kwargs)
    capture=ManagedCapture(settings,manager.home,popen=spawn)
    capture.start('eth0');capture._thread.join(5)
    value=capture.snapshot()
    assert value['state']=='stopped',value
    assert (value['received'],value['accepted'],value['skipped'])==(3,2,1)


def test_stop_cancels_a_start_still_preparing_its_settings(manager,monkeypatch):
    from threading import Event
    waiting,release=Event(),Event()
    started=[]
    def save(**changes):
        waiting.set();release.wait(2)
    monkeypatch.setattr(manager,'_save',save)
    monkeypatch.setattr(manager.capture,'start',lambda interface:started.append(interface))
    manager.start({'action':'capture_start','interface':'eth0'})
    assert waiting.wait(1)
    manager.start({'action':'capture_stop'})
    release.set();manager._thread.join(2)
    assert started==[]
    assert 'cancelled' in manager.snapshot()['job']['message']


def test_background_setting_persists_but_does_not_enable_external_geography(manager,monkeypatch,request):
    starts=[]
    monkeypatch.setattr(manager.background,'start',lambda interface:starts.append(interface))
    manager.start({'action':'background_start','interface':'eth0'})
    manager._thread.join(3)
    assert starts==['eth0']
    assert manager._background_enabled and not manager._geography_enabled
    saved=json.loads(manager.profile.read_text())
    assert saved['background_enabled'] and not saved['geography_enabled']
    restored=config.SupportConfiguration(manager.settings,home=manager.home)
    request.addfinalizer(restored.close)
    monkeypatch.setattr(restored.background,'start',lambda interface:starts.append(interface))
    restored.resume()
    assert starts==['eth0','eth0']
    restored.start({'action':'background_stop'})
    assert json.loads(manager.profile.read_text())['background_enabled'] is False


def test_explicit_geography_action_persists_its_separate_online_opt_in(manager,monkeypatch,request):
    calls=[]
    starts=[]
    monkeypatch.setattr(manager.background,'start',lambda interface:starts.append(interface))
    monkeypatch.setattr(manager.background,'refresh_geography',lambda:calls.append(True))
    manager.start({'action':'background_start','interface':'eth0'})
    manager._thread.join(3)
    manager.start({'action':'geography_refresh'})
    manager._thread.join(3)
    assert calls==[True]
    assert json.loads(manager.profile.read_text())['geography_enabled'] is True

    manager.start({'action':'geography_disable'})
    manager._thread.join(3)
    assert manager.snapshot()['geography_enabled'] is False
    assert json.loads(manager.profile.read_text())['geography_enabled'] is False
    restored=config.SupportConfiguration(manager.settings,home=manager.home)
    request.addfinalizer(restored.close)
    monkeypatch.setattr(restored.background,'start',lambda interface:starts.append(interface))
    restored.resume()
    assert starts==['eth0','eth0']
    assert restored._background_enabled is True
    assert restored._geography_enabled is False
    assert restored.background.geography_enabled() is False


@pytest.mark.parametrize('raw', [
    None, '['*1000+']'*1000,
])
def test_malformed_saved_profile_fails_closed_without_stopping_startup(manager,raw):
    if raw is None:
        raw=json.dumps(dict(schema=config.SCHEMA,configured=[],
                            settings=dict(interface='eth0',nmap_target='127.0.0.1/32',scan_folder=['Downloads'])))
    manager._paths()
    manager.profile.write_text(raw);manager.profile.chmod(0o600)
    restored=config.SupportConfiguration(manager.settings,home=manager.home)
    assert restored.snapshot()['job']['state']=='failed'
    assert restored._configured==set() and restored._background_enabled is False


def test_deeply_nested_qwen_profile_falls_back_to_setup_without_stopping_startup(manager):
    raw=b'['*1020  # Within the 1024-byte cap but deep enough to exhaust the decoder.
    directory=manager.home/'.config/megalodon'
    directory.mkdir(parents=True,exist_ok=True);directory.chmod(0o700)
    path=directory/'qwen-profile.json'
    path.write_bytes(raw);path.chmod(0o600)
    restored=config.SupportConfiguration(manager.settings,home=manager.home)
    assert restored.qwen_status['state']=='needs_setup'
    assert 'could not be validated' in restored.qwen_status['message']
    assert restored.settings.ai.enabled is manager.settings.ai.enabled


def test_failed_save_does_not_enable_geography_or_background(manager,monkeypatch):
    refreshed,started=[],[]
    monkeypatch.setattr(manager.background,'refresh_geography',lambda:refreshed.append(True))
    monkeypatch.setattr(manager.background,'start',lambda interface:started.append(interface))
    manager._paths()
    elsewhere=manager.home/'elsewhere.json';elsewhere.write_text('{}')
    os.symlink(elsewhere,manager.profile)
    manager.start({'action':'geography_refresh'});manager._thread.join(3)
    snapshot=manager.snapshot()
    assert snapshot['job']['state']=='failed' and snapshot['geography_enabled'] is False
    assert manager.background.geography_enabled() is False and refreshed==[]
    # Private paths are not echoed in the setup status.
    assert str(manager.home) not in json.dumps(snapshot)

    manager.profile.unlink()
    writes=[]
    original=config._atomic_write
    def fail_background_write(path,value,mode):
        writes.append(json.loads(value))
        if json.loads(value)['background_enabled']:
            raise OSError('test-only write failure')
        return original(path,value,mode)
    monkeypatch.setattr(config,'_atomic_write',fail_background_write)
    stopped=[]
    monkeypatch.setattr(manager.background,'stop',lambda:stopped.append(True))
    manager.start({'action':'background_start','interface':'eth0'});manager._thread.join(3)
    assert manager.snapshot()['job']['state']=='failed' and len(writes)==2
    # The monitor that started before the failed save is stopped again.
    assert started==['eth0'] and len(stopped)==2 and manager._background_enabled is False
    assert json.loads(manager.profile.read_text())['background_enabled'] is False


def test_failed_sensor_start_does_not_save_or_leave_background_running(manager,monkeypatch):
    started,stopped=[],[]
    monkeypatch.setattr(manager.background,'start',lambda interface:started.append(interface))
    monkeypatch.setattr(manager.background,'stop',lambda:stopped.append('background'))
    def unsafe_workspace(interface):
        raise ValueError('sensor workspace is unsafe')
    monkeypatch.setattr(manager.sensors,'start',unsafe_workspace,raising=False)
    monkeypatch.setattr(manager.sensors,'stop',lambda:stopped.append('sensors'),raising=False)
    manager.start({'action':'background_start','interface':'eth0'});manager._thread.join(3)
    assert manager.snapshot()['job']['state']=='failed'
    assert started==['eth0'] and stopped[-2:]==['sensors','background']
    assert manager._background_enabled is False
    assert json.loads(manager.profile.read_text())['background_enabled'] is False
    restored=config.SupportConfiguration(manager.settings,home=manager.home)
    assert restored._background_enabled is False


def test_failed_sensor_cleanup_still_stops_the_monitor(manager,monkeypatch):
    stopped,attempted=[],[]
    monkeypatch.setattr(manager.background,'start',lambda interface:None)
    monkeypatch.setattr(manager.background,'stop',lambda:stopped.append('background'))
    def partial_start(interface):
        attempted.append(interface)
        raise RuntimeError('can\'t start new thread')
    def unjoinable_stop():
        # Only the cleanup after a partial start fails to join.
        if attempted:
            raise RuntimeError('cannot join thread before it is started')
    monkeypatch.setattr(manager.sensors,'start',partial_start,raising=False)
    monkeypatch.setattr(manager.sensors,'stop',unjoinable_stop,raising=False)
    manager.start({'action':'background_start','interface':'eth0'});manager._thread.join(3)
    assert manager.snapshot()['job']['state']=='failed'
    assert attempted==['eth0'] and stopped==['background','background'] and manager._background_enabled is False
    assert not manager.profile.exists() or json.loads(manager.profile.read_text())['background_enabled'] is False


def test_slow_capture_shutdown_still_persists_background_stop(manager,monkeypatch):
    manager._save(background_enabled=True)
    stopped=[]
    def overrun():raise ValueError('Capture shutdown has not completed; check status again.')
    monkeypatch.setattr(manager.background,'stop',overrun)
    monkeypatch.setattr(manager.sensors,'stop',lambda:stopped.append('sensors'),raising=False)
    with pytest.raises(ValueError,match='shutdown has not completed'):
        manager.start({'action':'background_stop'})
    assert stopped==['sensors'] and manager._background_enabled is False
    assert json.loads(manager.profile.read_text())['background_enabled'] is False
    assert config.SupportConfiguration(manager.settings,home=manager.home)._background_enabled is False


def test_slow_capture_shutdown_error_survives_a_later_cleanup_failure(manager,monkeypatch):
    manager._save(background_enabled=True)
    def overrun():raise ValueError('Capture shutdown has not completed; check status again.')
    def sensors_fail():raise OSError('sensor stop failed')
    monkeypatch.setattr(manager.background,'stop',overrun)
    monkeypatch.setattr(manager.sensors,'stop',sensors_fail,raising=False)
    # The capture diagnostic is the one reported, and the stop is still saved.
    with pytest.raises(ValueError,match='shutdown has not completed'):
        manager.start({'action':'background_stop'})
    assert json.loads(manager.profile.read_text())['background_enabled'] is False


def test_concurrent_stop_keeps_the_saved_collector_scope(manager,monkeypatch):
    manager._save(background_enabled=True)
    configure=manager.companions.configure
    def stop_after_persist(updates,before_apply=None):
        def persist_then_stop():
            before_apply()
            manager.start({'action':'background_stop'})
        configure(updates,before_apply=persist_then_stop)
    monkeypatch.setattr(manager.companions,'configure',stop_after_persist)
    manager.start({'action':'nmap_configure','nmap_target':'192.168.1.0/24'});manager._thread.join(3)
    assert manager.snapshot()['job']['state']=='finished'
    saved=json.loads(manager.profile.read_text())
    assert saved['settings']['nmap_target']=='192.168.1.0/24' and saved['configured']==['nmap']
    assert saved['background_enabled'] is False
    restored=config.SupportConfiguration(manager.settings,home=manager.home)
    assert restored._settings['nmap_target']=='192.168.1.0/24' and restored._configured=={'nmap'}


def test_missing_capture_tools_fail_closed(manager,monkeypatch):
    monkeypatch.setattr(config,'capture_tools_available',lambda:False)
    started=[]
    monkeypatch.setattr(manager.capture,'start',lambda interface:started.append(interface))
    monkeypatch.setattr(manager.background,'start',lambda interface:started.append(interface))
    for action in ('capture_start','background_start'):
        manager.start({'action':action,'interface':'eth0'})
        manager._thread.join(3)
        assert manager.snapshot()['job']['state']=='failed'
    assert started==[]
    assert not manager._background_enabled


def test_live_endpoint_is_read_only_bounded_and_uses_existing_local_gates(endpoint,monkeypatch):
    code,value=request(endpoint,method='GET',body=b'',path='/api/live-connections')
    assert code==200 and value['schema']=='megalodon-live-connections-v1'
    assert value['connections']==[] and endpoint[2]==[]
    assert request(endpoint,method='GET',body=b'',path='/api/live-connections?limit=9999')[0]==400
    assert request(endpoint,method='GET',body=b'',path='/api/live-connections',omit=('X-Megalodon-Check',))[0]==403
    monkeypatch.setattr(dashboard,'_tool_management_user',lambda:False)
    assert request(endpoint,method='GET',body=b'',path='/api/live-connections')[0]==403


def test_workflow_endpoint_observes_without_model_or_service_execution(endpoint,monkeypatch):
    idle=dict(state='stopped',message='Not started',updated_at=None,metrics=[])
    monkeypatch.setattr(endpoint[1].sensors,'snapshot',lambda:dict(zeek=idle,suricata=idle))
    code,value=request(endpoint,method='GET',body=b'',path='/api/support-workflows')
    assert code==200 and value['schema']=='megalodon-support-workflows-v1'
    assert len(value['tools'])==12 and endpoint[2]==[]
    assert request(endpoint,method='GET',body=b'',path='/api/support-workflows?start=true')[0]==400
    assert request(endpoint,method='GET',body=b'',path='/api/support-workflows',omit=('X-Megalodon-Check',))[0]==403


@pytest.mark.parametrize('configured,expected', [('localhost','127.0.0.1'), ('127.0.0.2','127.0.0.2')])
@pytest.mark.parametrize('arguments', [['qwen_check'], ['model_stage_download','--catalog-id','qwen25-05b-q4km']])
def test_terminal_configuration_uses_configured_loopback(monkeypatch,configured,expected,arguments):
    requests=[]
    payload={'schema':config.SCHEMA,'token':'x'*32,
             'job':{'state':'finished','message':'Ready.'},
             'capture':{'state':'idle','accepted':0},'tools':[]}
    class Connection:
        def __init__(self,host,port,timeout):
            assert host==expected
        def request(self,method,path,**kwargs):
            requests.append((method,kwargs.get('headers',{}).get('Origin')))
        def getresponse(self):
            return SimpleNamespace(status=200,read=lambda limit:json.dumps(payload).encode())
        def close(self):
            pass
    monkeypatch.setattr('megalodon.config.load_settings',
                        lambda path:Settings(dashboard=DashboardSettings(host=configured)))
    monkeypatch.setattr(config,'HTTPConnection',Connection)
    assert config.main(arguments)==0
    assert requests==[('GET',None),('POST',f'http://{expected}:8797')]


def test_setup_action_refuses_while_a_tool_install_runs(manager):
    calls=[]
    manager.run=lambda argv,*a:calls.append(argv) or (b'',0)
    installer=SimpleNamespace(status=lambda:{'state':'running'})
    manager.startup=SimpleNamespace(installer=installer,snapshot=lambda:{'state':'idle'})
    with pytest.raises(config.ConfigBusy):
        manager.start({'action':'signature_update'})
    assert calls==[] and manager.snapshot()['job']['state']!='running'


def test_host_security_controls_reach_fixed_actions_and_finish_in_existing_lane(manager,monkeypatch):
    seen=[]
    monkeypatch.setattr(manager.host_security,'execute',lambda action:seen.append(action) or 'Fixed local check completed.')
    monkeypatch.setattr(manager,'_execute',lambda *a:pytest.fail('generic command runner called'))
    for action in ('audit','baseline','check','refresh'):
        manager._work({'action':'security_'+action})
        value=manager.snapshot()
        assert value['job']['state']=='finished'
        assert value['job']['message']=='Fixed local check completed.'
        assert next(row for row in value['tools'] if row['id']=='security')['state']=='ready'
    assert seen==['audit','baseline','check','refresh']


def test_snapshot_carries_cached_read_only_hardening_review(manager, monkeypatch):
    from megalodon import hardening_review
    calls = []
    def fake_review():
        calls.append(1)
        return dict(schema=hardening_review.SCHEMA, reviewed_at='2026-10-18T06:30:00Z', checks=[], summary={}, action_authority='none')
    monkeypatch.setattr(hardening_review, 'review', fake_review)
    clock = [1000.0]
    monkeypatch.setattr(config.time, 'monotonic', lambda: clock[0])
    first = manager.snapshot()['hardening']
    first['checks'].append('mutated')  # callers get a copy, not the cache
    assert manager.snapshot()['hardening']['checks'] == [] and len(calls) == 1
    clock[0] += config.HARDENING_TTL
    manager.snapshot()
    assert len(calls) == 2
    def broken():
        raise OSError('procfs unavailable')
    monkeypatch.setattr(hardening_review, 'review', broken)
    clock[0] += config.HARDENING_TTL
    value = manager.snapshot()['hardening']
    assert value['state'] == 'unavailable' and value['action_authority'] == 'none' and value['checks'] == []


def test_recovery_readiness_uses_the_same_host_snapshot_once(manager, monkeypatch):
    from megalodon import recovery_readiness
    source = dict(schema='megalodon-host-security-v1', audit=None, integrity=None,
                  feeds=[], feed_state='unavailable', baseline_present=True,
                  message='Context only.', action_authority='none',
                  audit_state='missing', integrity_state='missing')
    calls = []
    def captured():
        calls.append('host')
        return source
    original = recovery_readiness.review
    def projected(value):
        assert value is source
        calls.append('recovery')
        return original(value)
    monkeypatch.setattr(manager.host_security, 'snapshot', captured)
    monkeypatch.setattr(recovery_readiness, 'review', projected)
    monkeypatch.setattr(manager, '_execute', lambda *_: pytest.fail('GET executed a workflow'))
    value = manager.snapshot()
    assert calls == ['host', 'recovery']
    assert value['host_security'] is source
    assert value['recovery_readiness']['baseline_state'] == 'present'
    assert value['recovery_readiness']['restore_eligible'] is False
    assert value['recovery_readiness']['action_authority'] == 'none'
    for action in ('recovery_restore', 'recovery_scan', 'recovery_baseline'):
        with pytest.raises(ValueError):
            manager.start({'action': action})


def test_external_backup_evidence_is_read_only_and_never_changes_recovery_authority(manager, private_tmp_path, monkeypatch):
    from test_backup_evidence import NOW, install_evidence
    from megalodon import backup_evidence
    install_evidence(private_tmp_path)
    manager.home = private_tmp_path
    original = backup_evidence.snapshot
    monkeypatch.setattr(backup_evidence, 'snapshot', lambda home: original(home, now=NOW))
    monkeypatch.setattr(manager, '_execute', lambda *_: pytest.fail('GET executed a workflow'))
    value = manager.snapshot()
    assert value['backup_evidence']['state'] == 'verified_external_evidence'
    assert value['recovery_readiness']['restore_eligible'] is False
    assert value['recovery_readiness']['conflict_state'] == 'not_assessed'
    assert value['recovery_readiness']['causality_state'] == 'unavailable'
    for action in ('recovery_restore', 'backup_import', 'restore_test', 'backup_trust'):
        with pytest.raises(ValueError):
            manager.start({'action': action})
    trust = private_tmp_path / '.config/megalodon/recovery-trust.json'
    trust.unlink()
    value = manager.snapshot()
    assert value['backup_evidence'] == backup_evidence.unavailable()
    assert value['recovery_readiness']['restore_eligible'] is False


def test_concurrent_snapshots_share_one_hardening_review(manager, monkeypatch):
    import time
    from megalodon import hardening_review
    calls = []
    def slow_review():
        calls.append(1)
        time.sleep(0.2)  # long enough for an unserialized second caller to start its own review
        return dict(schema=hardening_review.SCHEMA, reviewed_at='2026-10-18T06:30:00Z', checks=[], summary={}, action_authority='none')
    monkeypatch.setattr(hardening_review, 'review', slow_review)
    threads = [Thread(target=manager._hardening_snapshot) for _ in range(3)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)
    assert len(calls) == 1


@pytest.fixture
def persistence_tree(tmp_path, monkeypatch):
    from functools import partial
    from megalodon import persistence_review
    root = tmp_path/'root'
    (root/'etc/cron.d').mkdir(parents=True)
    (root/'etc/cron.d/job').write_text('* * * * * root /bin/true\n')
    monkeypatch.setattr(persistence_review, 'PersistenceReview',
                        partial(persistence_review.PersistenceReview, root=root, now=lambda: '2026-10-18T06:30:00Z'))
    return root


def settle(manager):
    import threading
    for thread in threading.enumerate():
        if thread.name in ('megalodon-persistence-review', 'megalodon-process-review'):
            thread.join(10)


def test_snapshot_carries_cached_persistence_summary(manager, persistence_tree, monkeypatch):
    from megalodon import persistence_review
    calls = []
    original = persistence_review.summary
    monkeypatch.setattr(persistence_review, 'summary', lambda result: calls.append(1) or original(result))
    clock = [1000.0]
    monkeypatch.setattr(config.time, 'monotonic', lambda: clock[0])
    pending = manager.snapshot()['persistence']
    assert pending == dict(schema=persistence_review.SUMMARY_SCHEMA, state='pending', action_authority='none')
    settle(manager)
    value = manager.snapshot()['persistence']
    assert value['schema'] == persistence_review.SUMMARY_SCHEMA and value['baseline_at'] is None and value['items'] >= 1
    manager.snapshot()
    assert len(calls) == 1
    clock[0] += config.PERSISTENCE_TTL
    assert manager.snapshot()['persistence'] == value  # a stale summary is served while it refreshes
    settle(manager)
    assert len(calls) == 2
    review = persistence_review.PersistenceReview(manager.home)
    review.state.mkdir(parents=True, mode=0o700)
    (review.state/'baseline.json').write_text('{"schema":"forged"}')
    (review.state/'baseline.json').chmod(0o600)
    clock[0] += config.PERSISTENCE_TTL
    manager.snapshot()
    settle(manager)
    value = manager.snapshot()['persistence']
    assert value == dict(schema=persistence_review.SUMMARY_SCHEMA, state='unavailable', action_authority='none')


def test_persistence_review_never_runs_on_the_request_path(manager, persistence_tree, monkeypatch):
    from threading import Event
    from megalodon import persistence_review
    release, calls = Event(), []
    original = persistence_review.summary
    def slow(result):
        calls.append(1)
        assert release.wait(10)
        return original(result)
    monkeypatch.setattr(persistence_review, 'summary', slow)
    for _ in range(3):  # each request returns at once and starts no second review
        assert manager.snapshot()['persistence']['state'] == 'pending'
    release.set()
    settle(manager)
    assert len(calls) == 1 and 'state' not in manager.snapshot()['persistence']


def test_a_refresh_begun_before_a_baseline_does_not_overwrite_it(manager, persistence_tree, monkeypatch):
    from threading import Event
    from megalodon import persistence_review
    release, started = Event(), Event()
    original = persistence_review.summary
    def stale(result):
        if not started.is_set():
            started.set()
            assert release.wait(10)
        return original(result)
    monkeypatch.setattr(persistence_review, 'summary', stale)
    manager.snapshot()
    assert started.wait(10)
    manager._work({'action':'persistence_baseline'})
    assert manager.snapshot()['persistence']['baseline_at'] == '2026-10-18T06:30:00Z'
    release.set()
    settle(manager)
    assert manager.snapshot()['persistence']['baseline_at'] == '2026-10-18T06:30:00Z'


def test_persistence_baseline_action_records_only_an_initial_baseline(manager, persistence_tree):
    from megalodon import persistence_review
    assert config.validate_action({'action':'persistence_baseline'}) == {'action':'persistence_baseline'}
    for extra in ({'replace':True}, {'path':'/etc'}):
        with pytest.raises(ValueError):
            config.validate_action({'action':'persistence_baseline', **extra})
    manager.snapshot()
    settle(manager)
    assert manager.snapshot()['persistence']['baseline_at'] is None
    manager._work({'action':'persistence_baseline'})
    value = manager.snapshot()
    assert value['job']['state'] == 'finished' and 'not a known-clean state' in value['job']['message']
    assert next(row for row in value['tools'] if row['id']=='persistence')['state'] == 'ready'
    assert value['persistence']['baseline_at'] == '2026-10-18T06:30:00Z'  # the cache was refreshed
    path = persistence_review.PersistenceReview(manager.home).state/'baseline.json'
    recorded = path.read_bytes()
    manager._work({'action':'persistence_baseline'})
    value = manager.snapshot()
    assert value['job']['state'] == 'failed' and 'already exists' in value['job']['message']
    assert path.read_bytes() == recorded


def test_snapshot_with_worst_case_reviews_stays_below_the_browser_bound(manager, monkeypatch):
    from megalodon import persistence_review
    wide = '\U0001F600' * 400  # each escapes to 12 bytes, the costliest character in a JSON response
    result = dict(reviewed_at='2026-10-18T06:30:00Z', baseline_at='2026-10-18T06:00:00Z', items=[{}] * persistence_review.MAX_ITEMS,
                  findings=[dict(rule='CHANGED', path=wide, category='systemd', attack='T1543.002', detail=wide)] * persistence_review.MAX_FINDINGS,
                  findings_total=10**6, gaps=[wide] * persistence_review.MAX_GAPS, gaps_total=10**6, inventory_truncated=True,
                  incomplete_locations=['/x'] * len(persistence_review.LOCATIONS))
    worst = persistence_review.summary(result)
    assert all(len(json.dumps(text)) <= persistence_review.SUMMARY_TEXT_BYTES
               for text in [*worst['gaps'], *(f[k] for f in worst['findings'] for k in ('path', 'detail'))])
    monkeypatch.setattr(manager, '_persistence_snapshot', lambda: worst)
    from megalodon import gateway_review
    monkeypatch.setattr(gateway_review, '_BYTE_ORDER', 'little')  # test_gateway_review.route() is little-endian
    monkeypatch.setattr(manager, '_gateway_snapshot', lambda: worst_gateway(manager.home.parent))
    monkeypatch.setattr(manager, '_process_snapshot', lambda: worst_process(manager.home.parent))
    from megalodon.model_library import CATALOG
    manager.model_library._update(jobs=[dict(job_id=format(i,'032x'), catalog_id=CATALOG[0].id,
        state='staged_verified',bytes_received=CATALOG[0].size,error_code=None,
        started_at=1793675078,updated_at=1793675078) for i in range(16)],
        models=[dict(catalog_id=CATALOG[0].id,state='staged_verified',checked_at=1793675078)])
    manager.model_library._update(local_models=[dict(store_id='system',model=('a'*90)+f'{i:03}:x',
        manifest_sha256='f'*64,provider_sha256='f'*64,verified_bytes=96*1024**3,profile='large-local',
        state='files_verified',error_code=None,checked_at=1793675078) for i in range(16)])
    size = len(json.dumps(manager.snapshot(include_token=True), sort_keys=True, separators=(',', ':')).encode())
    assert size < 60 * 1024, size  # retain margin below the browser's 64-KiB response bound


def worst_gateway(tmp_path):
    from megalodon import gateway_review
    from test_gateway_review import arp, route, tree
    iface, gateway = 'abcdefghijklmno', '192.168.255.254'
    entries = [arp(f'192.168.{g}.{i}', f'aa:bb:cc:00:{g:02x}:00', device=iface)
               for g in range(gateway_review.MAX_GROUPS + 2) for i in range(100, 120)]
    root = tree(tmp_path/'gateway-root', [route(iface, gateway)], [arp(gateway, 'aa:bb:cc:00:00:00', device=iface)] + entries)
    session = {f'{iface} {gateway}': dict(mac='aa:bb:cc:ff:ff:ff', seen_at='2026-10-18T06:00:00Z')}
    worst = gateway_review.GatewayReview(tmp_path/'gateway-home', root=root).review(session)
    assert len(worst['findings']) == gateway_review.MAX_GROUPS + 1 and len(worst['shared']) == gateway_review.MAX_GROUPS
    return worst


def test_snapshot_carries_the_gateway_review_with_session_memory(manager, monkeypatch, tmp_path):
    from megalodon import gateway_review
    from test_gateway_review import GW, GW_MAC, OTHER_MAC, arp, route, tree
    from functools import partial
    monkeypatch.setattr(gateway_review, '_BYTE_ORDER', 'little')  # test_gateway_review.route() is little-endian
    root = tree(tmp_path/'net', [route('eth0', GW)], [arp(GW, GW_MAC)])
    monkeypatch.setattr(gateway_review, 'GatewayReview', partial(gateway_review.GatewayReview, root=root))
    clock = [1000.0]
    monkeypatch.setattr(config.time, 'monotonic', lambda: clock[0])
    value = manager.snapshot()['gateway']
    assert value['gateway']['mac'] == GW_MAC and value['compared_with'] is None and value['findings'] == []
    tree(tmp_path/'net', [route('eth0', GW)], [arp(GW, OTHER_MAC)])
    assert manager.snapshot()['gateway']['findings'] == []  # cached for GATEWAY_TTL
    clock[0] += config.GATEWAY_TTL
    value = manager.snapshot()['gateway']
    assert [f['rule'] for f in value['findings']] == ['GATEWAY_MAC_CHANGED'] and value['compared_with']['source'] == 'session'
    state = manager.home/'.local/share/megalodon/support/gateway-review'
    state.mkdir(parents=True, mode=0o700)
    (state/'baseline.json').write_text('{"schema":"forged"}')
    (state/'baseline.json').chmod(0o600)
    clock[0] += config.GATEWAY_TTL
    assert manager.snapshot()['gateway'] == dict(schema=gateway_review.SCHEMA, state='unavailable', action_authority='none')


def worst_process(tmp_path):
    from megalodon import process_network
    from test_process_network import UID, proc, row, tables
    root = tmp_path/'process-root'
    rows = [row(('2001:db8::5', 30000 + i * 4 + j), (f'2001:db8::{i:x}:{j:x}', 65535), '01', 5000 + i * 4 + j)
            for i in range(process_network.MAX_PROGRAMS + 2) for j in range(4)]
    tables(root, tcp6=rows)
    for i in range(process_network.MAX_PROGRAMS + 2):
        proc(root, 600 + i, '/tmp/' + '\U0001F600' * 200 + f'{i} (deleted)', [5000 + i * 4 + j for j in range(4)],
             comm='\U0001F600' * 5)
    worst = process_network.review(root, uid=UID)
    assert len(worst['programs']) == process_network.MAX_PROGRAMS
    assert all(len(r['flags']) == 2 and len(r['remotes']) == process_network.MAX_REMOTES for r in worst['programs'])
    return worst


def test_snapshot_carries_the_process_review_off_the_request_path(manager, monkeypatch, tmp_path):
    from threading import Event
    from megalodon import process_network
    from test_process_network import UID, proc, row, tables
    root = tmp_path/'process-host'
    tables(root, tcp=[row(('192.168.1.5', 51000), ('203.0.113.9', 443), '01', 101)])
    proc(root, 200, '/usr/bin/curl', [101], comm='curl')
    release, calls = Event(), []
    original = process_network.review
    def slow():
        calls.append(1)
        assert release.wait(10)
        return original(root, uid=UID)
    monkeypatch.setattr(process_network, 'review', slow)
    for _ in range(3):
        assert manager.snapshot()['process_network'] == dict(schema=process_network.SCHEMA, state='pending', action_authority='none')
    release.set()
    settle(manager)
    value = manager.snapshot()['process_network']
    assert len(calls) == 1 and value['programs'][0]['executable'] == '/usr/bin/curl'


@pytest.mark.parametrize('output,success', [(b'zeek version 8.0.12\n', True), (b'/example/bin/zeek version 8.0.12\n', True), (b'other', False)])
def test_prepare_zeek_checks_identity_without_capture(manager, monkeypatch, output, success):
    calls = []
    monkeypatch.setattr(config, 'zeek_binary', lambda home: '/example/bin/zeek')
    manager.run = lambda argv, *_: (calls.append(argv) or output, 0)
    manager.start({'action': 'zeek_check'})
    manager._thread.join(2)
    job = manager.snapshot()['job']
    assert calls == [['/example/bin/zeek', '--version']]
    assert (job['state'] == 'finished') == success
    assert (manager.root / 'zeek').exists() == success
    if success:
        assert '8.0.12' in job['message']
