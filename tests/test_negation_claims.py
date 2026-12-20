"""A model note may restate its narrow packet, never widen it into "no malware" or "the host is safe"."""
import pytest

from megalodon.negation_claims import overbroad

OVERBROAD = (
    "There is no malware on this machine.",
    "No sign of compromise was seen.",
    "Zero threats in the last hour.",
    "The host is safe.",
    "This traffic is completely benign.",
    "You are not compromised.",
    "The server has not been hacked.",
    "The system appears to be clean.",
    "This connection poses no threat.",
    "It is not a real threat.",
    "Nothing malicious happened.",
    "There is nothing to worry about.",
    "No need to worry.",
    "All clear.",
    "An attack has been ruled out.",
    "This cannot be an attack.",
    "It is definitely a false positive.",
    "The scan was just benign.",
    "The network is free of intrusions.",
    "The device is not vulnerable.",
    "There was no suspicious activity.",
)
SCOPED = (
    "T1046 Network Service Discovery is how a remote party maps open ports.",
    "Green means the process was seen running when the check last read it.",
    "There are 2 high and 1 medium findings, and no critical findings.",
    "Nothing was found in what the check could read.",
    "The packet does not show which process opened the connection.",
    "A service migration could explain the change.",
    "Attackers use this to find services before trying to log in.",
    "Capture coverage and source identity need verification.",
    "The risk is higher when the port faces the internet.",
)


@pytest.mark.parametrize("text", OVERBROAD)
def test_claims_of_absence_beyond_the_packet_are_found(text):
    assert overbroad(text)


@pytest.mark.parametrize("text", SCOPED)
def test_scoped_restatements_pass(text):
    assert overbroad(text) is None


def test_a_phrase_the_material_gave_may_be_repeated():
    given = "Status label: All clear: every check ran and found nothing."
    assert overbroad("All clear means every check ran and found nothing.", given) is None
    assert overbroad("All clear, so the host is safe.", given) == "host is safe"


def test_spacing_and_case_do_not_hide_a_claim():
    assert overbroad("THE   HOST\nIS  SAFE") == "HOST IS SAFE"
    assert overbroad(None) is None and overbroad(7) is None
