"""Look-alike domains: a looked-up name that imitates one of the operator's own domains.

The operator lists the domains worth imitating (their own, their bank, their mail provider). A name is a
look-alike of one when its registrable domain is not that domain and:

* `homoglyph` - after decoding punycode it reads the same once confusable characters are mapped to one form (a
  small subset of the Unicode TS #39 confusables: Cyrillic and Greek letters that look Latin, accents, digits that
  read as letters, and `rn` for `m`, `vv` for `w`);
* `typo` - its first label is within a Damerau-Levenshtein distance of 1 of the protected one (2 from ten
  characters up): one letter added, dropped, changed or two swapped;
* `combo` - its first label joins the protected label to a word with a hyphen (`paypal-login`);
* `tld_swap` - the same first label under another public suffix (`example.co` for `example.com`);
* `subdomain` - the protected domain is spelled out in front of another registrable domain
  (`example.com.account-check.net`).

Nothing is resolved or contacted. A look-alike is a reason to look, not proof of phishing: brands own many of
their look-alikes.
"""
from __future__ import annotations

import unicodedata

from . import public_suffix

MAX_PROTECTED = 64
MIN_LABEL = 4   # Shorter labels have too many innocent neighbours.

# Letters from other scripts that render like Latin ones, and digits read as letters.
_CONFUSABLE = str.maketrans({
    'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j', 'ԁ': 'd',
    'ѕ': 's', 'һ': 'h', 'ԛ': 'q', 'ԝ': 'w', 'ӏ': 'l', 'ɡ': 'g', 'ո': 'n', 'ս': 'u',
    'α': 'a', 'ο': 'o', 'ρ': 'p', 'ν': 'v', 'τ': 't', 'κ': 'k', 'ι': 'i', 'ε': 'e',
    '0': 'o', '1': 'l', '3': 'e', '5': 's',
})


def _decode(label):
    """A label as it is shown: punycode (`xn--`) decoded, or the label itself when it is not valid punycode."""
    if label.startswith('xn--'):
        try:
            return label[4:].encode('ascii').decode('punycode')
        except (UnicodeError, ValueError):
            return label
    return label


def skeleton(label):
    """One form for labels that look alike: decoded, accents removed, confusables mapped, then `rn`->`m`, `vv`->`w`."""
    text = unicodedata.normalize('NFKD', _decode(label).lower())
    text = ''.join(c for c in text if not unicodedata.combining(c)).translate(_CONFUSABLE)
    return text.replace('rn', 'm').replace('vv', 'w')


def damerau_levenshtein(a, b, limit=3):
    """Optimal string alignment distance (insertions, deletions, substitutions, adjacent swaps), capped at limit."""
    if abs(len(a) - len(b)) >= limit:
        return limit
    previous2, previous = None, list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        row = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = a[i - 1] != b[j - 1]
            row[j] = min(previous[j] + 1, row[j - 1] + 1, previous[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                row[j] = min(row[j], previous2[j - 2] + 1)
        if min(row) >= limit:
            return limit
        previous2, previous = previous, row
    return min(previous[-1], limit)


def protected_domains(values):
    """The operator's list as registrable domains, refusing what is not one (ValueError)."""
    if not isinstance(values, tuple) or len(values) > MAX_PROTECTED:
        raise ValueError(f'threat_detection.lookalike_domains must be up to {MAX_PROTECTED} domains')
    kept = []
    for value in values:
        if type(value) is not str:
            raise ValueError('threat_detection.lookalike_domains must be domain names')
        name = value.strip().lower().rstrip('.')
        try:
            name = name.encode('idna').decode('ascii')
        except UnicodeError:
            raise ValueError(f'threat_detection.lookalike_domains has an invalid domain: {value!r}') from None
        try:
            registrable = public_suffix.registrable_domain(name)
        except ValueError:
            registrable = None
        if registrable != name or len(name.split('.')[0]) < MIN_LABEL:
            raise ValueError(f'threat_detection.lookalike_domains must list registrable domains with a first label '
                             f'of {MIN_LABEL} or more characters, such as example.com: {value!r}')
        if name not in kept:
            kept.append(name)
    return tuple(kept)


def match(name, protected):
    """The first protected domain `name` imitates, as dict(kind, protected, registrable_domain), or None."""
    if type(name) is not str:
        return None
    name = name.strip().lower().rstrip('.')
    try:
        registrable = public_suffix.registrable_domain(name) if name else None
    except ValueError:
        return None    # Not a hostname: a sensor value that cannot imitate anything.
    if registrable is None or registrable in protected:
        return None
    label, _, suffix = registrable.partition('.')
    shape = skeleton(label)
    # Edits and added words are measured on the label as it is shown: one letter of an internationalized label
    # changes its punycode in several places, and two unrelated ones can differ by one punycode character.
    shown = _decode(label)
    front = name[:-len(registrable)].rstrip('.')
    for domain in protected:
        own, _, own_suffix = domain.partition('.')
        own_shown = _decode(own)
        kind = None
        if label == own and suffix != own_suffix:
            kind = 'tld_swap'
        elif shape == skeleton(own) and label != own:
            kind = 'homoglyph'
        elif damerau_levenshtein(shown, own_shown) <= (2 if len(own_shown) >= 10 else 1):
            kind = 'typo'
        elif shown.startswith(own_shown + '-') or shown.endswith('-' + own_shown):
            kind = 'combo'
        elif front == domain or front.endswith('.' + domain):
            kind = 'subdomain'
        if kind:
            return dict(kind=kind, protected=domain, registrable_domain=registrable, hostname=name)
    return None
