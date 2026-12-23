"""Boot integrity: kernels against their packages, changes against package activity, boot-time protections."""
from __future__ import annotations

from datetime import datetime, timedelta
import hashlib
import json
import os
from types import SimpleNamespace

import pytest

from megalodon import boot_integrity as bi
from megalodon import response_engine as re_

CMDLINE = "BOOT_IMAGE=/vmlinuz-6.1.0-9 root=UUID=abcd ro quiet\n"


@pytest.fixture
def root(tmp_path):
    base = tmp_path / "root"
    files = {
        "boot/vmlinuz-6.1.0-9": b"kernel image 6.1.0-9",
        "boot/initrd.img-6.1.0-9": b"initramfs 6.1.0-9",
        "boot/grub/grub.cfg": b"menuentry 'Debian' {\n  linux /vmlinuz-6.1.0-9 root=UUID=abcd ro quiet\n}\n",
        "boot/efi/EFI/debian/grubx64.efi": b"bootloader",
        "etc/default/grub": b'GRUB_CMDLINE_LINUX_DEFAULT="quiet"\n',
        "proc/cmdline": CMDLINE.encode(),
        "sys/kernel/security/lockdown": b"none [integrity] confidentiality\n",
        "sys/module/module/parameters/sig_enforce": b"Y\n",
        "var/log/dpkg.log": b"2026-01-01 10:00:00 status installed base-files:amd64 13\n",
    }
    for path, data in files.items():
        (base / path).parent.mkdir(parents=True, exist_ok=True)
        (base / path).write_bytes(data)
    (base / "sys/firmware/efi/efivars").mkdir(parents=True)
    (base / f"{bi.SECURE_BOOT_VAR}").write_bytes(b"\x06\x00\x00\x00\x01")
    (base / "var/lib/dpkg/info").mkdir(parents=True)
    (base / "var/lib/dpkg/info/linux-image-6.1.0-9-amd64.md5sums").write_text(
        f"{hashlib.md5(files['boot/vmlinuz-6.1.0-9']).hexdigest()}  boot/vmlinuz-6.1.0-9\n")
    return base


def rules(report):
    return sorted((f["rule_id"], f["subject"]) for f in report["findings"])


def package_activity_now(root):
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(root / "var/log/dpkg.log", "a") as log:
        log.write(f"{stamp} trigproc initramfs-tools:all 0.142 <none>\n")


def test_a_clean_machine_and_its_protections_are_recorded(root, tmp_path):
    manifest = tmp_path / "boot.json"
    result = bi.baseline(manifest, root=str(root))
    assert result["files"] == 5 and result["findings"] == [] and oct(manifest.stat().st_mode & 0o777) == "0o600"
    assert result["kernel"]["secure_boot"] is True and result["kernel"]["lockdown"] == "integrity"
    assert result["kernel"]["sig_enforce"] == "Y"
    report = bi.check(manifest)
    assert report["findings"] == [] and report["explained"] == []


def test_tampered_kernel_initramfs_and_bootloader(root, tmp_path):
    manifest = tmp_path / "boot.json"
    bi.baseline(manifest, root=str(root))
    (root / "boot/vmlinuz-6.1.0-9").write_bytes(b"kernel image 6.1.0-9, patched")      # no update made this
    (root / "boot/initrd.img-6.1.0-9").write_bytes(b"initramfs with an extra hook")
    (root / "boot/efi/EFI/debian/shimx64.efi").write_bytes(b"another bootloader")
    with open(root / "boot/grub/grub.cfg", "a") as cfg:
        cfg.write("menuentry 'x' {\n  linux /vmlinuz-6.1.0-9 ro init=/bin/sh\n}\n")
    report = bi.check(manifest)
    assert rules(report) == [
        ("BOOT_CONFIG_CHANGED", "/boot/grub/grub.cfg"), ("BOOT_FILE_ADDED", "/boot/efi/EFI/debian/shimx64.efi"),
        ("BOOT_FILE_CHANGED", "/boot/initrd.img-6.1.0-9"), ("BOOT_PACKAGE_MISMATCH", "/boot/vmlinuz-6.1.0-9"),
        ("CMDLINE_WEAKENED", "/boot/grub/grub.cfg")]
    assert report["findings"][0]["rule_id"] == "BOOT_PACKAGE_MISMATCH"
    assert report["findings"][0]["severity"] == "CRITICAL"
    weakened = next(f for f in report["findings"] if f["rule_id"] == "CMDLINE_WEAKENED")
    assert weakened["parameters"] == ["init=/bin/sh"]


def test_an_initramfs_rebuilt_during_an_update_is_explained(root, tmp_path):
    manifest = tmp_path / "boot.json"
    bi.baseline(manifest, root=str(root))
    package_activity_now(root)
    (root / "boot/initrd.img-6.1.0-9").write_bytes(b"initramfs rebuilt by update-initramfs")
    (root / "boot/vmlinuz-6.1.0-10").write_bytes(b"new kernel")
    report = bi.check(manifest)
    assert report["findings"] == []
    assert sorted(e["subject"] for e in report["explained"]) == ["/boot/initrd.img-6.1.0-9", "/boot/vmlinuz-6.1.0-10"]
    assert "package activity" in report["explained"][0]["detail"]
    bi.accept(manifest)
    assert bi.check(manifest)["explained"] == []


@pytest.mark.parametrize("minutes,explained", [(-20, True), (3, True), (20, False), (-40, False)])
def test_a_change_up_to_30_minutes_after_or_5_before_package_activity_is_explained(root, tmp_path, minutes,
                                                                                    explained):
    """`minutes` is when the package activity was, against the change (now): a change from 5 minutes before to
    30 minutes after the activity is the update's own; one made earlier or later is not."""
    manifest = tmp_path / "boot.json"
    bi.baseline(manifest, root=str(root))
    stamp = (datetime.now() + timedelta(minutes=minutes)).strftime("%Y-%m-%d %H:%M:%S")
    with open(root / "var/log/dpkg.log", "a") as log:
        log.write(f"{stamp} trigproc initramfs-tools:all 0.142 <none>\n")
    (root / "boot/initrd.img-6.1.0-9").write_bytes(b"initramfs rebuilt")
    report = bi.check(manifest)
    assert [e["subject"] for e in report["explained"]] == (["/boot/initrd.img-6.1.0-9"] if explained else [])
    assert rules(report) == ([] if explained else [("BOOT_FILE_CHANGED", "/boot/initrd.img-6.1.0-9")])


def test_a_kernel_installed_by_yum_is_explained(root, tmp_path):
    # yum logs local time with no year: `%b %d %H:%M:%S message`.
    manifest = tmp_path / "boot.json"
    bi.baseline(manifest, root=str(root))
    (root / "var/log/dpkg.log").unlink()
    stamp = datetime.now().strftime("%b %d %H:%M:%S")
    (root / "var/log/yum.log").write_text(f"{stamp} Installed: kernel-3.10.0-1160.119.1.el7.x86_64\n")
    (root / "boot/vmlinuz-6.1.0-10").write_bytes(b"new kernel")
    report = bi.check(manifest)
    assert report["findings"] == []
    assert [e["subject"] for e in report["explained"]] == ["/boot/vmlinuz-6.1.0-10"]


def test_a_yum_stamp_takes_the_year_the_log_was_written_in(tmp_path):
    log = tmp_path / "var/log/yum.log"
    log.parent.mkdir(parents=True)
    log.write_text("Dec 31 23:50:00 Updated: kernel-a\n"
                   "Feb 29 08:00:00 Updated: kernel-b\n"     # 2024's: 2025 has no February 29
                   "Jan 02 09:30:00 Installed: kernel-c\n"
                   "Loaded plugins: fastestmirror\n")
    written = datetime(2025, 1, 3, 12, 0).timestamp()
    os.utime(log, (written, written))
    assert [t.replace(tzinfo=None) for t in bi.package_activity(str(tmp_path))] == [
        datetime(2024, 2, 29, 8, 0), datetime(2024, 12, 31, 23, 50), datetime(2025, 1, 2, 9, 30)]

def test_a_log_line_with_a_date_python_cannot_take_is_one_unread_line(tmp_path):
    """A day no month has, a month 13, year 0, the calendar's last second or an offset past a day stopped the
    whole check with a traceback; each is one line not read, and the lines around it still explain changes.
    Python 3.11 can place the calendar's last second in local time and 3.12 cannot, so either way is right for
    those two lines: only the dated lines Python reads the same on every version are compared."""
    logs = tmp_path / "var/log"
    logs.mkdir(parents=True)
    (logs / "dpkg.log").write_text("2026-02-30 10:00:00 install a\n"
                                   "2026-13-01 10:00:00 install b\n"
                                   "0000-01-01 00:00:00 install c\n"
                                   "9999-12-31 23:59:59 install d\n"
                                   "2026-01-02 10:00:00 status installed e\n")
    (logs / "dnf.rpm.log").write_text("2026-02-30T10:00:00+0000 SUBDEBUG Upgrade: f\n"
                                      "2026-01-03T10:00:00+9999 SUBDEBUG Upgrade: g\n"
                                      "9999-12-31T23:59:59 SUBDEBUG Upgrade: h\n"
                                      "2026-01-04T10:00:00Z SUBDEBUG Upgrade: i\n")
    found = [t.replace(tzinfo=None) for t in bi.package_activity(str(tmp_path))]
    assert [t for t in found if t.year < 9999] == [datetime(2026, 1, 2, 10, 0), datetime(2026, 1, 4, 10, 0)]


@pytest.mark.parametrize("written", [253402300800 * 4, -62135596800 * 4, 253402300800 - 3600])
def test_a_log_written_at_a_time_python_cannot_take_still_gives_its_dated_lines(tmp_path, monkeypatch, written):
    """A package log whose modification time is past year 9999 (or before year 1) stopped the check: the yum
    lines, which take their year from that time, are left unplaced; dated lines in other logs still count."""
    logs = tmp_path / "var/log"
    logs.mkdir(parents=True)
    (logs / "dpkg.log").write_text("2026-01-02 10:00:00 status installed e\n")
    (logs / "yum.log").write_text("Dec 31 22:00:00 Updated: kernel-a\n")
    # ext4 holds times only to 2446; btrfs and tmpfs hold these, so hand the reader the time the file would have.
    # bi.os is the os module itself, and pytest's own output capture calls os.fstat during the test on Python
    # 3.11: keep every other field of the real answer and change only the modification time.
    real = os.fstat

    def fstat(fd):
        info = real(fd)
        fields = {name: getattr(info, name) for name in dir(info) if name.startswith("st_")}
        return SimpleNamespace(**{**fields, "st_mtime": written})
    monkeypatch.setattr(bi.os, "fstat", fstat)
    found = bi.package_activity(str(tmp_path))
    assert datetime(2026, 1, 2, 10, 0) in [t.replace(tzinfo=None) for t in found]


def test_a_check_with_an_unreadable_log_date_still_reports(root, tmp_path):
    manifest = tmp_path / "boot.json"
    bi.baseline(manifest, root=str(root))
    with open(root / "var/log/dpkg.log", "a") as log:
        log.write("2026-02-30 10:00:00 install grub-efi\n")
    (root / "boot/efi/EFI/debian/grubx64.efi").write_bytes(b"another bootloader")
    assert rules(bi.check(manifest)) == [("BOOT_FILE_CHANGED", "/boot/efi/EFI/debian/grubx64.efi")]


def test_dnf_starting_is_not_package_activity(root, tmp_path):
    """dnf writes its start to dnf.rpm.log on every run, the hourly `dnf makecache` too; only what it installs
    explains a change."""
    manifest = tmp_path / "boot.json"
    bi.baseline(manifest, root=str(root))
    stamp = datetime.now().astimezone().strftime("%Y-%m-%dT%H:%M:%S%z")
    (root / "var/log/dnf.rpm.log").write_text(f"{stamp} INFO --- logging initialized ---\n")
    (root / "boot/efi/EFI/debian/grubx64.efi").write_bytes(b"another bootloader")
    assert rules(bi.check(manifest)) == [("BOOT_FILE_CHANGED", "/boot/efi/EFI/debian/grubx64.efi")]
    with open(root / "var/log/dnf.rpm.log", "a") as log:
        log.write(f"{stamp} SUBDEBUG Upgrade: grub2-efi-x64-1:2.12-10.fc41.x86_64\n")
    report = bi.check(manifest)
    assert report["findings"] == [] and [e["subject"] for e in report["explained"]] == [
        "/boot/efi/EFI/debian/grubx64.efi"]


def test_setting_the_modification_time_back_does_not_hide_a_change(root, tmp_path):
    manifest = tmp_path / "boot.json"
    bi.baseline(manifest, root=str(root))
    # The only package activity is long ago. The edited initramfs claims, by its mtime, to date from then.
    target = root / "boot/initrd.img-6.1.0-9"
    target.write_bytes(b"initramfs with an extra hook")
    old = datetime(2026, 1, 1, 10, 5).timestamp()
    os.utime(target, (old, old))
    report = bi.check(manifest)
    assert rules(report) == [("BOOT_FILE_CHANGED", "/boot/initrd.img-6.1.0-9")]
    assert report["explained"] == []


def test_weakened_boot_time_protections(root, tmp_path):
    manifest = tmp_path / "boot.json"
    bi.baseline(manifest, root=str(root))
    (root / "proc/cmdline").write_text(CMDLINE.strip() + " module.sig_enforce=0 lockdown=none\n")
    (root / bi.SECURE_BOOT_VAR).write_bytes(b"\x06\x00\x00\x00\x00")
    (root / "sys/kernel/security/lockdown").write_text("[none] integrity confidentiality\n")
    (root / "sys/module/module/parameters/sig_enforce").write_text("N\n")
    report = bi.check(manifest)
    assert rules(report) == [("CMDLINE_WEAKENED", "kernel:cmdline"), ("LOCKDOWN_WEAKENED", "kernel:lockdown"),
                             ("MODULE_SIGNATURES_OFF", "kernel:sig_enforce"),
                             ("SECURE_BOOT_DISABLED", "kernel:secure_boot")]
    assert next(f for f in report["findings"] if f["subject"] == "kernel:cmdline")["parameters"] == [
        "lockdown=none", "module.sig_enforce=0"]
    # A harmless change to the command line is reported, at a lower level.
    (root / "proc/cmdline").write_text(CMDLINE.strip() + " splash\n")
    assert ("CMDLINE_CHANGED", "kernel:cmdline") in rules(bi.check(manifest))


def test_a_quoted_grub_default_that_weakens_the_kernel_is_reported_during_an_update(root, tmp_path):
    manifest = tmp_path / "boot.json"
    bi.baseline(manifest, root=str(root))
    package_activity_now(root)            # the edit hides inside an update window: the change itself is explained
    (root / "etc/default/grub").write_text('GRUB_CMDLINE_LINUX_DEFAULT="quiet module.sig_enforce=0"\n'
                                           'GRUB_CMDLINE_LINUX="audit=0"\n')
    report = bi.check(manifest)
    assert [e["subject"] for e in report["explained"]] == ["/etc/default/grub"]
    assert rules(report) == [("CMDLINE_WEAKENED", "/etc/default/grub")]
    assert report["findings"][0]["parameters"] == ["audit=0", "module.sig_enforce=0"]



def test_a_grub_settings_drop_in_is_watched_as_the_settings_file_is(root, tmp_path):
    # grub-mkconfig reads /etc/default/grub, then each /etc/default/grub.d/*.cfg: a drop-in sets the command line as
    # the main file does, and the next update-grub puts it in grub.cfg.
    drop_ins = root / "etc/default/grub.d"
    drop_ins.mkdir()
    (drop_ins / "50-cloudimg-settings.cfg").write_text('GRUB_CMDLINE_LINUX_DEFAULT="console=ttyS0"\n')
    manifest = tmp_path / "boot.json"
    bi.baseline(manifest, root=str(root))
    assert "/etc/default/grub.d/50-cloudimg-settings.cfg" in json.loads(manifest.read_text())["files"]
    (drop_ins / "99-quiet.cfg").write_text('GRUB_CMDLINE_LINUX_DEFAULT="$GRUB_CMDLINE_LINUX_DEFAULT lockdown=none"\n')
    report = bi.check(manifest)
    assert rules(report) == [("BOOT_CONFIG_CHANGED", "/etc/default/grub.d/99-quiet.cfg"),
                             ("CMDLINE_WEAKENED", "/etc/default/grub.d/99-quiet.cfg")]
    assert next(f for f in report["findings"] if f["rule_id"] == "CMDLINE_WEAKENED")["parameters"] == ["lockdown=none"]


def test_a_protection_that_can_no_longer_be_read_is_a_gap(root, tmp_path):
    manifest = tmp_path / "boot.json"
    assert bi.baseline(manifest, root=str(root))["kernel"]["lockdown"] == "integrity"
    (root / "sys/kernel/security/lockdown").unlink()               # securityfs unmounted
    (root / bi.SECURE_BOOT_VAR).unlink()
    report = bi.check(manifest)
    assert report["findings"] == []
    lost = [gap for gap in report["gaps"] if "can no longer be read" in gap]
    assert len(lost) == 2 and any(gap.startswith("kernel lockdown was recorded as 'integrity'") for gap in lost) \
        and any(gap.startswith("Secure Boot was recorded as True") for gap in lost)


def test_a_mismatched_packaged_kernel_is_reported_at_baseline(root, tmp_path):
    (root / "boot/vmlinuz-6.1.0-9").write_bytes(b"already patched")
    result = bi.baseline(tmp_path / "boot.json", root=str(root))
    assert [(f["rule_id"], f["subject"]) for f in result["findings"]] == [
        ("BOOT_PACKAGE_MISMATCH", "/boot/vmlinuz-6.1.0-9")]


def test_findings_reach_the_response_engine_and_the_cli(root, tmp_path, capsys):
    manifest = tmp_path / "boot.json"
    bi.baseline(manifest, root=str(root))
    (root / "sys/module/module/parameters/sig_enforce").write_text("N\n")
    signals = re_.path_signals(bi.check(manifest), "boot", "subject")
    policy = tmp_path / "policy.toml"
    re_.write_default_policy(policy)
    re_.run(policy_path=policy, ledger=tmp_path / "ledger.jsonl", state_path=tmp_path / "state.json",
            signals=signals, protected=set())
    decision = json.loads((tmp_path / "ledger.jsonl").read_text().splitlines()[0])
    assert decision["playbook"] == "boot-tampering"
    assert [a["action"] for a in decision["actions"]] == ["collect_evidence", "notify"]
    from megalodon.cli import main
    with pytest.raises(SystemExit) as exit_:
        main(["boot", "check", "--manifest", str(manifest)])
    assert exit_.value.code == 1
    assert json.loads(capsys.readouterr().out)["findings"][0]["rule_id"] == "MODULE_SIGNATURES_OFF"
    os.chmod(manifest, 0o644)
    with pytest.raises(SystemExit) as exit_:
        main(["boot", "check", "--manifest", str(manifest)])
    assert exit_.value.code == 2


@pytest.mark.parametrize("added, parameter", [
    ("audit=off", "audit=off"),                     # audit= takes "off" in any case, as "0"
    ("audit=OFF", "audit=OFF"),
    ("apparmor=00", "apparmor=00"),                 # kstrtoul(value, 0): octal and hex zeros, a leading "+"
    ("apparmor=0x0", "apparmor=0x0"),
    ("selinux=+0", "selinux=+0"),
    ("enforcing=0X00", "enforcing=0X00"),
    ('apparmor="0"', "apparmor=0"),                 # the kernel drops quotes around a value
    ("ima-appraise=off", "ima-appraise=off"),       # "-" and "_" are the same in a parameter's name
    ("ima_appraise=offline", "ima_appraise=offline"),   # only "off" is compared
    ("ima_appraise=log", "ima_appraise=log"),       # log and fix stop appraisal being enforced, as off does
    ("ima_appraise=fix", "ima_appraise=fix"),
])
def test_a_protection_switched_off_however_the_kernel_reads_it_is_reported(root, tmp_path, added, parameter):
    manifest = tmp_path / "boot.json"
    bi.baseline(manifest, root=str(root))
    (root / "proc/cmdline").write_text(CMDLINE.strip() + f" {added}\n")
    report = bi.check(manifest)
    assert rules(report) == [("CMDLINE_WEAKENED", "kernel:cmdline")]
    assert report["findings"][0]["parameters"] == [parameter]


@pytest.mark.parametrize("added", ["audit=offline", "apparmor=0x", "apparmor=08", "selinux=01", "audit=1",
                                   "mitigations=Off", "ima_appraise=enforce"])
def test_a_value_the_kernel_does_not_read_as_off_is_only_a_change(root, tmp_path, added):
    # The kernel refuses "offline", "0x" and "08" and so keeps the protection on; "Off" is not mitigations' "off".
    manifest = tmp_path / "boot.json"
    bi.baseline(manifest, root=str(root))
    (root / "proc/cmdline").write_text(CMDLINE.strip() + f" {added}\n")
    assert rules(bi.check(manifest)) == [("CMDLINE_CHANGED", "kernel:cmdline")]


def test_a_boot_file_that_cannot_be_read_now_is_a_gap_not_a_removal(root, tmp_path, monkeypatch):
    """A baseline recorded as root and a check run without it: the kernel is still there, only unreadable."""
    manifest = tmp_path / "boot.json"
    bi.baseline(manifest, root=str(root))
    real = bi._sha256
    monkeypatch.setattr(bi, "_sha256", lambda path: (None, None) if path.endswith("vmlinuz-6.1.0-9") else real(path))
    report = bi.check(manifest)
    assert report["findings"] == []
    assert any(gap.startswith("/boot/vmlinuz-6.1.0-9 could not be read") for gap in report["gaps"])
    os.remove(root / "boot/initrd.img-6.1.0-9")       # a real removal beside it is still reported
    assert rules(bi.check(manifest)) == [("BOOT_FILE_REMOVED", "/boot/initrd.img-6.1.0-9")]


def test_a_folder_that_cannot_be_listed_now_removes_nothing(root, tmp_path, monkeypatch):
    manifest = tmp_path / "boot.json"
    bi.baseline(manifest, root=str(root))
    real = os.walk

    def walk(top, *args, onerror=None, **kwargs):
        if top.endswith("/boot"):
            if onerror is not None:
                onerror(PermissionError(13, "Permission denied", top))
            return iter(())
        return real(top, *args, onerror=onerror, **kwargs)
    monkeypatch.setattr(bi.os, "walk", walk)
    report = bi.check(manifest)
    assert not [f for f in report["findings"] if f["rule_id"] == "BOOT_FILE_REMOVED"]
    assert any("could not be listed" in gap for gap in report["gaps"])


def test_a_check_that_stopped_at_the_file_limit_claims_no_removal(root, tmp_path, monkeypatch):
    manifest = tmp_path / "boot.json"
    bi.baseline(manifest, root=str(root))
    monkeypatch.setattr(bi, "MAX_FILES", 2)
    report = bi.check(manifest)
    assert not [f for f in report["findings"] if f["rule_id"] == "BOOT_FILE_REMOVED"]
    assert any("only the first 2 boot files" in gap for gap in report["gaps"])
