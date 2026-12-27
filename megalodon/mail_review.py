"""Mail review: offline checks of one saved email for the marks of a phishing or malware message.

Many break-ins start with a message. ``megalodon mail check FILE.eml`` reads one ``.eml`` file the owner saved and
reports what is suspicious about it. It is read only and offline: it opens no link, loads no picture and runs no
attachment. It parses headers and the MIME structure, reads the names (and, within tight caps, the contents) of
archive attachments, and compares domains. It never fetches anything and never executes anything.

It reports:

* ``MAIL_FROM_NAME_MISMATCH`` (MEDIUM): the From display name shows a domain of its own that is not the domain the
  message is actually from -- the old trick of putting ``service@yourbank.com`` in the name and a stranger in the
  address.
* ``MAIL_REPLY_ELSEWHERE`` (MEDIUM): a Reply-To on a different registrable domain than From, so a reply leaves for
  somewhere the sender did not appear to be. Return-Path (the envelope bounce address, not where a reply goes) is
  not used for this: a legitimate message sent through a mailing service often has a different bounce domain.
* ``MAIL_SENDER_CHECK_FAILED`` (HIGH): an Authentication-Results header *added by a provider the owner named*
  reports SPF, DKIM or DMARC fail or softfail.
* ``MAIL_SENDER_CHECK_UNVERIFIED`` (LOW): sender authentication cannot be trusted here -- either there is no
  Authentication-Results header the owner's named provider stamped, or there is none at all. A sender can write
  their own Authentication-Results header, so an untrusted one proves nothing.
* ``MAIL_LINK_MISMATCH`` (MEDIUM): a link whose visible text names one registrable domain while its target is
  another -- the text says one place, the click goes to another.
* ``MAIL_LOOKALIKE_DOMAIN`` (HIGH): a sender or link domain that imitates one of the owner's protected domains
  (``threat_detection.lookalike_domains``), via :mod:`megalodon.lookalike`.
* ``MAIL_RISKY_ATTACHMENT`` (HIGH for a program, MEDIUM for a macro-enabled document or disk image): an attachment,
  or a file inside an attached archive, whose type can run code or carry it.

What it shows is domains, extensions and reasons -- never the message text, a subject line, a body, a full address
or a file name. It never says an email is safe; it says what it checked. Size, MIME nesting and archive expansion
are capped, and the header and archive parsing is fuzzed (``tools/fuzz_targets.py``). Authentication-Results is the
one header believed only on the owner's say-so; every other check reads the message as the untrusted thing it is.
"""
from __future__ import annotations

import email
from email import policy
from email.utils import getaddresses
from html.parser import HTMLParser
import io
import lzma
from pathlib import Path
import re
from urllib.parse import urlsplit
import zipfile
import zlib

from . import lookalike, public_suffix

MAX_EML_BYTES = 32 * 1024 * 1024
MAX_PARTS = 2000
MAX_HEADER_ADDRESSES = 200
MAX_HTML_BYTES = 8 * 1024 * 1024
MAX_LINKS = 5000
MAX_ATTACHMENT_BYTES = 64 * 1024 * 1024       # an attached archive larger than this is noted, not read
MAX_ARCHIVE_ENTRIES = 10_000
MAX_ARCHIVE_DEPTH = 2                          # a zip, and one level of zip inside it
MAX_INNER_BYTES = 4 * 1024 * 1024             # the largest nested archive entry decompressed to read its names
MAX_ARCHIVE_BUDGET = 64 * 1024 * 1024         # total bytes decompressed across one attachment's nested archives

# extension -> (severity, short reason). Shown by extension only, never with the file's name.
RISKY_EXTENSIONS = {
    'exe': ('HIGH', 'a Windows program'), 'scr': ('HIGH', 'a Windows program'),
    'com': ('HIGH', 'a Windows program'), 'pif': ('HIGH', 'a Windows program'),
    'cpl': ('HIGH', 'a Windows control-panel program'), 'msi': ('HIGH', 'a Windows installer'),
    'msp': ('HIGH', 'a Windows installer patch'), 'bat': ('HIGH', 'a batch script'),
    'cmd': ('HIGH', 'a batch script'), 'ps1': ('HIGH', 'a PowerShell script'),
    'vbs': ('HIGH', 'a Visual Basic script'), 'vbe': ('HIGH', 'a Visual Basic script'),
    'js': ('HIGH', 'a script'), 'jse': ('HIGH', 'a script'), 'wsf': ('HIGH', 'a Windows script'),
    'wsh': ('HIGH', 'a Windows script host file'), 'hta': ('HIGH', 'an HTML application that runs code'),
    'jar': ('HIGH', 'a Java program'), 'lnk': ('HIGH', 'a shortcut that can run a command'),
    'scf': ('HIGH', 'a shortcut that can run a command'), 'reg': ('HIGH', 'a registry edit'),
    'chm': ('HIGH', 'compiled help that can run code'), 'msc': ('HIGH', 'a management console file'),
    'iso': ('MEDIUM', 'a disk image that mounts as a drive'), 'img': ('MEDIUM', 'a disk image'),
    'vhd': ('MEDIUM', 'a disk image'), 'vhdx': ('MEDIUM', 'a disk image'),
    'docm': ('MEDIUM', 'a macro-enabled Word document'), 'dotm': ('MEDIUM', 'a macro-enabled Word template'),
    'xlsm': ('MEDIUM', 'a macro-enabled Excel workbook'), 'xlam': ('MEDIUM', 'a macro-enabled Excel add-in'),
    'xltm': ('MEDIUM', 'a macro-enabled Excel template'), 'pptm': ('MEDIUM', 'a macro-enabled PowerPoint'),
    'potm': ('MEDIUM', 'a macro-enabled PowerPoint template'), 'ppam': ('MEDIUM', 'a macro-enabled PowerPoint add-in'),
}
ARCHIVE_EXTENSIONS = frozenset({'zip'})       # only ZIP is read here; its central directory needs no decompression
_DOMAIN = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}))+')

RULES = {
    'MAIL_FROM_NAME_MISMATCH': ('MEDIUM', 'The From display name shows one domain while the message is sent from '
                                'another, a common way to borrow a trusted name.'),
    'MAIL_REPLY_ELSEWHERE': ('MEDIUM', 'A reply would go to a different registrable domain than the one the message '
                             'is from.'),
    'MAIL_SENDER_CHECK_FAILED': ('HIGH', 'An Authentication-Results header added by a provider you named reports a '
                                 'sender-authentication failure (SPF, DKIM or DMARC).'),
    'MAIL_SENDER_CHECK_UNVERIFIED': ('LOW', 'Sender authentication cannot be trusted: no Authentication-Results from '
                                     'a provider you named. A sender can write their own, so an untrusted one proves '
                                     'nothing.'),
    'MAIL_LINK_MISMATCH': ('MEDIUM', 'A link\'s visible text names one registrable domain while it points at '
                           'another.'),
    'MAIL_LOOKALIKE_DOMAIN': ('HIGH', 'A sender or link domain imitates one of your protected domains.'),
    'MAIL_RISKY_ATTACHMENT': ('HIGH', 'An attachment, or a file inside an attached archive, is of a type that can '
                              'run or carry code.'),
}


class MailError(ValueError):
    """The file could not be read as an email within the limits."""


def _finding(rule, detail, severity=None, **extra):
    default, summary = RULES[rule]
    return dict(rule_id=rule, severity=severity or default, detail=detail, summary=summary, **extra)


def _registrable(host):
    """The registrable domain of a hostname, lower-cased, or None if it is not a hostname."""
    if not isinstance(host, str):
        return None
    host = host.strip().strip('.').lower()
    if not host:
        return None
    try:
        return public_suffix.registrable_domain(host)
    except ValueError:
        return None


def _address_domain(value):
    """The registrable domain of a single address string's addr-spec, or None."""
    pairs = getaddresses([value]) if isinstance(value, str) else []
    if not pairs:
        return None
    _name, addr = pairs[0]
    _, _, host = addr.rpartition('@')
    return _registrable(host)


def _hostnames_in_text(text):
    """Full hostnames (not reduced to the registrable domain) named by tokens in a short text, de-duplicated.

    The look-alike check needs the whole hostname: a protected domain spelled out in front of another registrable
    domain (``paypal.com.attacker.test``) is only seen when the subdomain labels are kept."""
    found = []
    for match in _DOMAIN.finditer(text or ''):
        host = match.group(0).strip('.').lower()
        if host and host not in found and _registrable(host):
            found.append(host)
        if len(found) >= 32:
            break
    return found


def _link_target(href):
    """The hostname an anchor points at, lower-cased, or None for a host-less or non-web link.

    A URL parser is used so a target with a query or fragment but no path slash (``http://evil.test?x=1``) still
    yields its host, and a scheme other than http(s) (``mailto:``, ``tel:``, ``javascript:``) is ignored."""
    href = (href or '').strip()
    low = href.lower()
    if low.startswith(('http://', 'https://', '//')):
        probe = href
    elif ':' in href.split('/', 1)[0]:
        return None                       # another scheme, not a web link
    else:
        probe = '//' + href               # a bare host or a relative reference
    try:
        host = urlsplit(probe).hostname
    except ValueError:
        return None
    return host.lower() if host else None


class _Links(HTMLParser):
    """From anchors only: (visible-text, target) registrable-domain mismatch pairs, and every full target and
    visible-text hostname for the look-alike check."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.pairs = []
        self.hosts = []              # full hostnames (link targets and visible-text domains), for look-alikes
        self._href = None
        self._text = []

    def _add_host(self, host):
        if host and host not in self.hosts and len(self.hosts) < MAX_LINKS:
            self.hosts.append(host)

    def handle_starttag(self, tag, attrs):
        if tag == 'a' and len(self.pairs) < MAX_LINKS:
            self._href = next((v for k, v in attrs if k == 'href'), None)
            self._text = []

    def handle_data(self, data):
        if self._href is not None and sum(len(t) for t in self._text) < 4096:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == 'a' and self._href is not None:
            target_host = _link_target(self._href)
            self._add_host(target_host)
            target = _registrable(target_host)
            for shown_host in _hostnames_in_text(''.join(self._text)):
                self._add_host(shown_host)
                shown = _registrable(shown_host)
                if target and shown and shown != target:
                    self.pairs.append((shown, target))
            self._href = None
            self._text = []


def _archive_names(data, depth, budget):
    """Risky entries (extension, reason, inside) found by reading an attached ZIP's names, capped and bomb-safe.

    The central directory gives entry names without decompressing anything. A nested ZIP is decompressed only within
    a strict per-entry and total budget, one level deep, so a zip bomb cannot be unpacked here."""
    findings, gaps = [], []
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError, NotImplementedError, ValueError) as exc:
        return findings, [f'an attached archive could not be read ({type(exc).__name__})']
    with archive:
        members = archive.infolist()
        if len(members) > MAX_ARCHIVE_ENTRIES:
            return findings, [f'an attached archive has more than {MAX_ARCHIVE_ENTRIES} entries and was not read']
        for member in members:
            if member.is_dir():
                continue
            ext = member.filename.rsplit('.', 1)[-1].lower() if '.' in member.filename else ''
            if ext in RISKY_EXTENSIONS:
                severity, reason = RISKY_EXTENSIONS[ext]
                findings.append((ext, reason, severity, True))
            elif ext in ARCHIVE_EXTENSIONS:
                if depth >= MAX_ARCHIVE_DEPTH:
                    gaps.append('a nested archive beyond the depth limit was not opened')
                    continue
                if member.file_size > MAX_INNER_BYTES or member.file_size > budget[0]:
                    gaps.append('a nested archive was too large to read within the budget')
                    continue
                try:
                    inner = archive.read(member)                 # bounded by file_size checks above
                except (zipfile.BadZipFile, OSError, RuntimeError, ValueError,
                        zlib.error, lzma.LZMAError, EOFError) as exc:
                    gaps.append(f'a nested archive could not be read ({type(exc).__name__})')
                    continue
                budget[0] -= len(inner)
                nested, nested_gaps = _archive_names(inner, depth + 1, budget)
                findings.extend(nested)
                gaps.extend(nested_gaps)
    return findings, gaps


def _header_domains(message, raw_message, header, gaps):
    """(address registrable domains, display-name registrable domains, full hostnames) for an address header.

    The registrable domains drive the name/reply comparisons; the full hostnames are the look-alike candidates
    (the look-alike check needs the whole hostname). Display-name domains are those inside a parsed address's own
    display name, so they alone can say the name shows a domain. ``raw_message`` is a compat32 parse (the unmodified
    header bytes): its hostnames that are not an address or display-name domain are still look-alike candidates, so
    a malformed header is covered, but are never reported as a display name. Every ``local-part@`` is stripped
    before that scan, so an address local part (a dotted one can read like a domain) is never surfaced."""
    raw = message.get_all(header) or []
    raw_text = ' '.join(str(v) for v in (raw_message.get_all(header) or []))
    try:
        pairs = getaddresses([str(v) for v in raw])[:MAX_HEADER_ADDRESSES]
    except (ValueError, IndexError):
        pairs = []
        gaps.append(f'the {header} header could not be parsed as addresses')
    addr_domains, name_domains, hostnames = [], [], []

    def add_host(host):
        if host and host not in hostnames and len(hostnames) < 64:
            hostnames.append(host)

    for name, addr in pairs:
        _, _, host = addr.rpartition('@')
        host = host.strip().strip('.').lower()
        registrable = _registrable(host)
        if registrable:
            add_host(host)
            if registrable not in addr_domains:
                addr_domains.append(registrable)
        for shown_host in _hostnames_in_text(name):
            add_host(shown_host)
            shown = _registrable(shown_host)
            if shown and shown not in name_domains:
                name_domains.append(shown)
    without_locals = re.sub(r'[^\s<>()@,;:"]+@', ' ', raw_text)
    for shown_host in _hostnames_in_text(without_locals):
        add_host(shown_host)
    return addr_domains, name_domains, hostnames


def _authentication(message, trusted):
    """(a trusted failure reason or None, whether any trusted header was seen)."""
    seen_trusted = False
    for raw in message.get_all('Authentication-Results') or []:
        text = str(raw)
        head = text.split(';', 1)[0].strip().split()
        authserv = head[0].lower() if head else ''
        if authserv not in trusted:
            continue
        seen_trusted = True
        for method in ('dmarc', 'dkim', 'spf'):
            match = re.search(rf'\b{method}\s*=\s*([a-z]+)', text, re.I)
            if match and match.group(1).lower() in ('fail', 'softfail', 'permerror'):
                return f'{method}={match.group(1).lower()}', True
    return None, seen_trusted


def check(path, protected=(), trusted_authserv=()):
    """Review one .eml file. Returns a report dict; raises MailError if it cannot be read within the limits."""
    path = Path(path).expanduser()
    trusted = {a.strip().lower() for a in trusted_authserv if a and a.strip()}
    # Read the one handle and bound the read itself: a size checked by stat before a separate read can be beaten by
    # the file growing or being replaced in between, and read_bytes() would read to EOF without a limit.
    try:
        with open(path, 'rb') as handle:
            raw = handle.read(MAX_EML_BYTES + 1)
    except OSError as exc:
        raise MailError(f'{path} cannot be read: {exc.strerror}') from None
    if len(raw) > MAX_EML_BYTES:
        raise MailError(f'{path} is larger than {MAX_EML_BYTES // 1024 ** 2} MiB')
    if not raw.strip():
        raise MailError(f'{path} is empty')
    import hashlib
    sha256 = hashlib.sha256(raw).hexdigest()
    try:
        message = email.message_from_bytes(raw, policy=policy.default)
        raw_message = email.message_from_bytes(raw, policy=policy.compat32)
    except Exception as exc:   # the email package raises a range of errors on malformed input; none should abort
        raise MailError(f'{path.name} could not be parsed as an email: {type(exc).__name__}') from None

    findings, gaps, checked, candidate_hosts = [], [], [], []

    from_addr, from_name, from_hosts = _header_domains(message, raw_message, 'From', gaps)
    reply_addr, _reply_name, reply_hosts = _header_domains(message, raw_message, 'Reply-To', gaps)
    _return_addr, _return_name, return_hosts = _header_domains(message, raw_message, 'Return-Path', gaps)
    candidate_hosts += from_hosts + reply_hosts + return_hosts
    checked.append('the From, Reply-To and Return-Path domains')

    from_domain = from_addr[0] if from_addr else None
    for shown in from_name:
        if from_domain and shown != from_domain:
            findings.append(_finding('MAIL_FROM_NAME_MISMATCH',
                                     f'the From name shows {shown} but the message is from {from_domain}',
                                     name_domain=shown, from_domain=from_domain))
    # Reply-To only: Return-Path is the envelope bounce address, not where a human reply goes.
    reply_elsewhere = [d for d in reply_addr if from_domain and d != from_domain]
    for other in reply_elsewhere:
        findings.append(_finding('MAIL_REPLY_ELSEWHERE',
                                 f'a reply would go to {other}, not {from_domain}',
                                 reply_domain=other, from_domain=from_domain))

    failure, seen_trusted = _authentication(message, trusted)
    checked.append('the Authentication-Results header (trusted only from a provider you named)')
    if failure:
        findings.append(_finding('MAIL_SENDER_CHECK_FAILED', f'a provider you named reports {failure}',
                                 result=failure))
    elif not seen_trusted:
        findings.append(_finding('MAIL_SENDER_CHECK_UNVERIFIED',
                                 'no Authentication-Results from a provider you named' if trusted
                                 else 'no mail provider named to trust (pass --trusted-results AUTHSERV-ID)'))

    parts, links, attachments, archives = 0, 0, 0, 0
    budget = [MAX_ARCHIVE_BUDGET]
    for part in message.walk():
        parts += 1
        if parts > MAX_PARTS:
            gaps.append(f'the message has more than {MAX_PARTS} parts; the rest were not read')
            break
        content_type = part.get_content_type()
        disposition = part.get_content_disposition()
        filename = part.get_filename()
        if content_type == 'text/html' and disposition != 'attachment':
            try:
                html = part.get_content()
            except (LookupError, ValueError):
                gaps.append('an HTML part could not be decoded')
                continue
            if not isinstance(html, str) or len(html) > MAX_HTML_BYTES:
                gaps.append('an HTML part was too large to read' if isinstance(html, str) else
                            'an HTML part could not be decoded')
                continue
            parser = _Links()
            try:
                parser.feed(html)
            except (ValueError, AssertionError):
                gaps.append('an HTML part could not be parsed')
            candidate_hosts += parser.hosts          # every link target and text host, for the look-alike check
            for shown, target in parser.pairs:
                links += 1
                findings.append(_finding('MAIL_LINK_MISMATCH', f'a link reads {shown} but points at {target}',
                                         text_domain=shown, target_domain=target))
        elif disposition == 'attachment' or filename:
            attachments += 1
            ext = filename.rsplit('.', 1)[-1].lower() if filename and '.' in filename else ''
            if ext in RISKY_EXTENSIONS:
                severity, reason = RISKY_EXTENSIONS[ext]
                findings.append(_finding('MAIL_RISKY_ATTACHMENT', f'an attachment is a .{ext} file ({reason})',
                                         severity=severity, extension=ext, inside_archive=False))
            if ext in ARCHIVE_EXTENSIONS or content_type in ('application/zip', 'application/x-zip-compressed'):
                archives += 1
                try:
                    payload = part.get_payload(decode=True)
                except (LookupError, ValueError):
                    payload = None
                if payload is None:
                    gaps.append('an attached archive could not be decoded')
                elif len(payload) > MAX_ATTACHMENT_BYTES:
                    gaps.append(f'an attached archive larger than {MAX_ATTACHMENT_BYTES // 1024 ** 2} MiB was '
                                'not read')
                else:
                    risky, archive_gaps = _archive_names(payload, 0, budget)
                    gaps.extend(archive_gaps)
                    for ext, reason, severity, _inside in risky:
                        findings.append(_finding('MAIL_RISKY_ATTACHMENT',
                                                 f'an attached archive contains a .{ext} file ({reason})',
                                                 severity=severity, extension=ext, inside_archive=True))
    checked.append(f'{links} link(s) in HTML parts for a text/target domain mismatch')
    checked.append(f'{attachments} attachment(s)' + (f', {archives} of them archives, for risky file types'
                                                     if archives else ' for risky file types'))

    protected = lookalike.protected_domains(tuple(protected)) if not isinstance(protected, tuple) else protected
    if protected:
        seen = []
        for host in candidate_hosts:
            hit = lookalike.match(host, protected)
            if hit and (hit['registrable_domain'], hit['protected']) not in seen:
                seen.append((hit['registrable_domain'], hit['protected']))
                findings.append(_finding('MAIL_LOOKALIKE_DOMAIN',
                                         f'{hit["registrable_domain"]} imitates your {hit["protected"]} '
                                         f'({hit["kind"]})', **hit))
        checked.append(f'every sender and link domain against your {len(protected)} protected domain(s)')
    else:
        checked.append('no protected domains are set, so look-alikes were not checked '
                       '(threat_detection.lookalike_domains)')

    return {'schema': 'megalodon-mail-review-v1', 'sha256': sha256,
            'findings': sorted(findings, key=lambda f: (f['rule_id'], f.get('detail', ''))),
            'checked': checked, 'gaps': gaps}
