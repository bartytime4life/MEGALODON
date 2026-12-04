"""The managed Wireshark profile: MEGALODON's detector views as Wireshark files.

Fixed text only. Nothing here is built from traffic, settings or operator
input, and no file names a host. The colouring rules, saved filters, filter
buttons and columns give the optional Wireshark window the same vocabulary as
the HUD's detectors, so a finding can be inspected packet by packet without
typing a filter. Every filter uses header fields that survive the managed
window's 256-byte snapshot.
"""
from __future__ import annotations

# The two preferences every managed launch has always pinned.
LEGACY_PREFERENCES = b'# Managed MEGALODON capture profile\ncapture.prom_mode: FALSE\nnameres.network_name: FALSE\n'
PREFERENCES = (LEGACY_PREFERENCES
               + b'nameres.mac_name: FALSE\nnameres.transport_name: FALSE\n'
               + b'gui.column.format: "No.", "%m", "Time", "%t", "Source", "%s", "Src port", "%S", '
               + b'"Destination", "%d", "Dst port", "%D", "Protocol", "%p", "Length", "%L", "Info", "%i"\n')

# (label, display filter, why MEGALODON looks at it). Order is colouring priority.
VIEWS = (
    ('MEGALODON ARP reply', 'arp.opcode == 2', 'ARP_SPOOFING reads sender bindings from replies'),
    ('MEGALODON DHCP server', 'udp.srcport == 67 || udp.srcport == 547', 'ROGUE_DHCP reads server replies'),
    ('MEGALODON router advert', 'icmpv6.type == 134', 'ROGUE_IPV6_ROUTER reads router advertisements'),
    ('MEGALODON neighbour advert', 'icmpv6.type == 136', 'NDP_SPOOFING reads neighbour advertisements'),
    ('MEGALODON connection attempt', 'tcp.flags.syn == 1 && tcp.flags.ack == 0',
     'PORT_SCAN, SLOW_SCAN, HOST_SWEEP and BRUTE_FORCE count connection attempts'),
    ('MEGALODON refused or reset', 'tcp.flags.reset == 1', 'Resets often answer a scan'),
    ('MEGALODON DNS query', 'dns.flags.response == 0', 'DNS detectors read query names'),
    ('MEGALODON DNS off port 53', 'tcp.port == 853 || udp.port == 853', 'DNS_BYPASS: DNS over TLS or QUIC'),
    ('MEGALODON TLS ClientHello', 'tls.handshake.type == 1', 'TLS detectors read ClientHello fingerprints'),
)
# The original generated file wrote foreground before background. The fixed
# launcher may upgrade that exact file while preserving customized rules.
LEGACY_COLORFILTERS_SHA256 = '4445ed31df095bb78e7cfcd078864479db9a1bae6f3aa9abdc30ff28bbe6dc93'

# Foreground and background are listed here as 16-bit RGB triples. On disk
# Wireshark requires the background triple first.
_COLOURS = (
    ('[0,0,0]', '[65535,49151,49151]'), ('[0,0,0]', '[65535,56540,43690]'),
    ('[0,0,0]', '[65535,56540,43690]'), ('[0,0,0]', '[65535,61680,49344]'),
    ('[0,0,0]', '[56540,61680,65535]'), ('[65535,65535,65535]', '[32896,8224,8224]'),
    ('[0,0,0]', '[53456,65535,56540]'), ('[0,0,0]', '[61680,53456,65535]'),
    ('[0,0,0]', '[58082,58082,65535]'),
)


def _plain(text: str) -> str:
    if not text.isascii() or any(c in text for c in '"@\\\r\n') or not text.isprintable():
        raise ValueError('profile text must be plain')
    return text


def files() -> dict[str, bytes]:
    """File name -> exact content for the MEGALODON profile directory."""
    colours = ['# Managed MEGALODON colouring rules']
    saved = []
    buttons = ['# Managed MEGALODON filter buttons']
    for (raw_label, raw_expression, raw_comment), (foreground, background) in zip(VIEWS, _COLOURS, strict=True):
        label, expression, comment = _plain(raw_label), _plain(raw_expression), _plain(raw_comment)
        colours.append(f'@{label}@{expression}@{background}{foreground}')
        saved.append(f'"{label}" {expression}')
        buttons.append(f'"TRUE","{label.removeprefix("MEGALODON ")}","{expression}","{comment}"')
    return {
        'preferences': PREFERENCES,
        'colorfilters': ('\n'.join(colours) + '\n').encode('ascii'),
        'dfilters': ('\n'.join(saved) + '\n').encode('ascii'),
        'dfilter_buttons': ('\n'.join(buttons) + '\n').encode('ascii'),
    }
