"""Synthetic passive update evidence; no host queries or service invocations."""
import os

from megalodon.apt_update_evidence import operational_evidence
from megalodon.hardening_review import update_checks


def test_missing_artifacts_do_not_establish_execution(tmp_path):
    evidence = operational_evidence(tmp_path)
    assert evidence['scheduler'] == evidence['execution'] == 'unverified'
    assert evidence['timer_artifact'] == evidence['upgrade_stamp_mtime'] == 'not observed'


def test_static_mask_and_stamp_are_not_runtime_proof(tmp_path):
    timer = tmp_path/'etc/systemd/system/apt-daily-upgrade.timer'
    timer.parent.mkdir(parents=True)
    timer.symlink_to('/dev/null')
    stamp = tmp_path/'var/lib/apt/periodic/upgrade-stamp'
    stamp.parent.mkdir(parents=True)
    stamp.touch()
    os.utime(stamp, (1700000000, 1700000000))
    evidence = operational_evidence(tmp_path)
    assert evidence['timer_artifact'] == 'static mask observed'
    assert evidence['upgrade_stamp_mtime'] == '2023-11-14T22:13:20Z'
    assert evidence['execution'] == evidence['scheduler'] == 'unverified'


def test_empty_timer_file_is_a_mask(tmp_path):
    # systemd reads a unit file with nothing in it as masked, as it does a link to /dev/null.
    folder = tmp_path/'etc/systemd/system'
    folder.mkdir(parents=True)
    (folder/'apt-daily-upgrade.timer').touch()
    assert operational_evidence(tmp_path)['timer_artifact'] == 'static mask observed'
    (folder/'apt-daily-upgrade.timer').write_text('[Timer]\nOnCalendar=daily\n')
    assert operational_evidence(tmp_path)['timer_artifact'] == 'static unit file observed'


def test_indirect_parent_is_not_followed(tmp_path):
    root = tmp_path/'root'
    root.mkdir()
    outside = tmp_path/'outside'
    outside.mkdir()
    (root/'var').symlink_to(outside, target_is_directory=True)
    assert operational_evidence(root)['upgrade_stamp_mtime'] == 'not observed'


def test_configuration_and_artifacts_never_create_operational_pass(tmp_path):
    conf = tmp_path/'etc/apt/apt.conf.d'
    conf.mkdir(parents=True)
    (conf/'20auto-upgrades').write_text('APT::Periodic::Unattended-Upgrade "1";')
    row = update_checks(tmp_path)[0]
    assert row['state'] == 'review'
    assert row['action_status'] == 'not_attempted'
    assert row['update_evidence']['execution'] == 'unverified'
