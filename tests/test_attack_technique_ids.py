"""The ATT&CK technique IDs on findings must exist and must apply to Linux.

ATT&CK 20 retired Impair Defenses (T1562) and moved its parts to Disable or
Modify Tools (T1685); Clear Linux or Mac System Logs moved from T1070.002 to
T1685.006. Four other IDs named Windows or macOS techniques.
"""
import pathlib
import re

from megalodon import binary_integrity, boot_integrity, device_watch, hardening_drift
from megalodon import journal_integrity, log_integrity, tamper

ROOT = pathlib.Path(__file__).resolve().parent.parent
RETIRED = {'T1562', 'T1562.001', 'T1070.002'}
NOT_LINUX = {'T1574.009', 'T1574.010', 'T1091', 'T1553.006'}
TECHNIQUE = re.compile(r'\bT\d{4}(?:\.\d{3})?\b')


def test_no_module_or_guide_cites_a_retired_or_non_linux_technique():
    cited = {}
    for path in sorted((ROOT / 'megalodon').glob('*.py')) + sorted((ROOT / 'docs').glob('*.md')):
        for found in TECHNIQUE.findall(path.read_text(encoding='utf-8')):
            if found in RETIRED | NOT_LINUX:
                cited.setdefault(found, []).append(path.name)
    assert cited == {}


def test_findings_carry_the_current_linux_techniques():
    assert log_integrity.TECHNIQUE == journal_integrity.TECHNIQUE == 'T1685.006'
    assert tamper._finding(sorted(tamper.RULES)[0], 'subject', 'detail')['techniques'] == ['T1685']
    assert hardening_drift.RULES['HARDENING_WEAKENED'][1] == ['T1685']
    assert hardening_drift.RULES['PROGRAM_WRITABLE'][1] == ['T1574']
    assert boot_integrity.RULES['CMDLINE_WEAKENED'][1] == ['T1542', 'T1685']
    assert boot_integrity.RULES['SECURE_BOOT_DISABLED'][1] == ['T1542', 'T1553']
    assert device_watch.RULES['NEW_USB_STORAGE'][1] == ['T1200', 'T1052']
    assert device_watch.RULES['NEW_REMOVABLE_DISK'][1] == ['T1200', 'T1052']
    assert binary_integrity.TECHNIQUE['PROGRAM_WRITABLE'] == 'T1574'
