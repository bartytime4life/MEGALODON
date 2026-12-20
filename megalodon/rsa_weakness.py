"""Number-theory checks on RSA public moduli: keys that can be factored from the public number alone.

Four published weaknesses are tested, each with exact integer arithmetic and no private key:

* ``RSA_SHARED_PRIME`` (CRITICAL): two different moduli share a prime, so the greatest common divisor factors both
  (Heninger, Durumeric, Wustrow and Halderman, "Mining Your Ps and Qs", USENIX Security 2012). All moduli are checked
  at once with Bernstein's product and remainder trees, so n keys cost about one multiplication tree, not n^2 GCDs.
* ``RSA_CLOSE_PRIMES`` (CRITICAL): the two primes are so close that Fermat's method, which walks a = ceil(sqrt(N))
  upward until a^2 - N is a square b^2, finds N = (a - b)(a + b) within ``FERMAT_ROUNDS`` steps (CVE-2022-26320,
  Bock 2022; printers and Rambus SafeZone generated such keys).
* ``RSA_SMALL_FACTOR`` (CRITICAL): the modulus is divisible by a prime below 2^16 (an even or otherwise damaged
  number cannot be a sound RSA modulus).
* ``RSA_ROCA`` (HIGH): the modulus has the fingerprint of the Infineon RSALib generator (CVE-2017-15361, Nemec,
  Sys, Svenda, Klinec and Matyas, CCS 2017). Its primes are p = k * M + (65537^a mod M) for a primorial M, so N mod r
  lies in the subgroup that 65537 generates modulo every small prime r of M. A random modulus passes all 38 tests with
  negligible probability; Coppersmith's method then factors 512 to 2048-bit keys in CPU-hours to CPU-years.

A factor is never returned, printed or stored: a finding names the key by a fingerprint of its public modulus only.
A clean result means none of these four tests applies. It does not prove a key was well generated.
"""
from __future__ import annotations

import hashlib
import math

FERMAT_ROUNDS = 1000
SMALL_PRIME_LIMIT = 1 << 16
MAX_MODULI = 4096
MIN_BITS = 64
MAX_BITS = 16384      # Fermat's walk squares the whole number 1,000 times: a huge "key" would stall the run

RULES = {
    'RSA_SHARED_PRIME': ('CRITICAL', ['T1552.004'],
                         'This RSA modulus shares a prime with another modulus read here: the greatest common '
                         'divisor of the two public numbers factors both, and anyone holding both public keys can '
                         'rebuild both private keys.'),
    'RSA_CLOSE_PRIMES': ('CRITICAL', ['T1552.004'],
                         "This RSA modulus's two primes are so close that Fermat's method factors it from the public "
                         'number in a few steps (CVE-2022-26320).'),
    'RSA_SMALL_FACTOR': ('CRITICAL', ['T1552.004'],
                         'This RSA modulus is divisible by a small prime, so it is not the product of two large '
                         'primes and gives no security.'),
    'RSA_ROCA': ('HIGH', ['T1552.004'],
                 'This RSA modulus has the fingerprint of the Infineon RSALib key generator (ROCA, CVE-2017-15361): '
                 "for 512 to 2048-bit keys, Coppersmith's method computes the private key from the public key in "
                 'CPU-hours to CPU-years. Larger keys from it are not known to be practical to factor, but they come '
                 'from the flawed generator and should be replaced.'),
}
RANK = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')

# The primes whose product forms the ROCA generator's modulus M for 512-bit to 2048-bit keys, as in the published
# detector (Nemec et al. 2017, table 1): every prime from 3 to 167.
ROCA_PRIMES = (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103,
               107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167)
ROCA_GENERATOR = 65537


def _primes_below(limit):
    sieve = bytearray([1]) * limit
    sieve[0:2] = b'\0\0'
    for value in range(2, math.isqrt(limit - 1) + 1):
        if sieve[value]:
            sieve[value * value::value] = bytes(len(range(value * value, limit, value)))
    return [value for value in range(limit) if sieve[value]]


_SMALL = None
_ROCA_SUBGROUPS = None


def _small_primes():
    """(primes below SMALL_PRIME_LIMIT, their product), built once."""
    global _SMALL
    if _SMALL is None:
        primes = _primes_below(SMALL_PRIME_LIMIT)
        _SMALL = (primes, _product(primes))
    return _SMALL


def _roca_subgroups():
    global _ROCA_SUBGROUPS
    if _ROCA_SUBGROUPS is None:
        groups = []
        for prime in ROCA_PRIMES:
            members, value = set(), 1
            while value not in members:
                members.add(value)
                value = value * ROCA_GENERATOR % prime
            groups.append((prime, frozenset(members)))
        _ROCA_SUBGROUPS = tuple(groups)
    return _ROCA_SUBGROUPS


def _product(values):
    values = list(values) or [1]
    while len(values) > 1:
        values = [values[i] * values[i + 1] if i + 1 < len(values) else values[i] for i in range(0, len(values), 2)]
    return values[0]


# CPython divides big integers in quadratic time, which makes the top of a remainder tree slow. Burnikel and
# Ziegler's recursive division ("Fast Recursive Division", MPI-I-98-1-022, 1998) brings it to near multiplication
# cost: 1,024 moduli of 2,048 bits take about 2 seconds instead of 11.
_DIVISION_LIMIT = 4000


def _div2n1n(a, b, n):
    if a.bit_length() - n <= _DIVISION_LIMIT:
        return divmod(a, b)
    pad = n & 1
    if pad:
        a, b, n = a << 1, b << 1, n + 1
    half = n >> 1
    mask = (1 << half) - 1
    b1, b2 = b >> half, b & mask
    q1, r = _div3n2n(a >> n, (a >> half) & mask, b, b1, b2, half)
    q2, r = _div3n2n(r, a & mask, b, b1, b2, half)
    return q1 << half | q2, (r >> 1 if pad else r)


def _div3n2n(a12, a3, b, b1, b2, n):
    if a12 >> n == b1:
        q, r = (1 << n) - 1, a12 - (b1 << n) + b1
    else:
        q, r = _div2n1n(a12, b1, n)
    r = (r << n | a3) - q * b2
    while r < 0:
        q, r = q - 1, r + b
    return q, r


def _mod(a, b):
    """a % b for a >= 0 and b > 0, by recursive division once both are large."""
    n = b.bit_length()
    if n <= _DIVISION_LIMIT or a.bit_length() - n <= _DIVISION_LIMIT:
        return a % b
    mask, parts, r = (1 << n) - 1, [], 0
    while a:
        parts.append(a & mask)
        a >>= n
    for part in reversed(parts):
        _q, r = _div2n1n((r << n) | part, b, n)
    return r


def key_id(modulus: int) -> str:
    """A public fingerprint of the modulus: SHA-256 of its big-endian bytes, first 16 bytes in hex."""
    return 'rsa:' + hashlib.sha256(modulus.to_bytes((modulus.bit_length() + 7) // 8, 'big')).hexdigest()[:32]


def small_factor(modulus: int) -> bool:
    """True when a prime below SMALL_PRIME_LIMIT divides the modulus (one GCD against their product)."""
    primes, product = _small_primes()
    if modulus < SMALL_PRIME_LIMIT:
        return any(modulus % p == 0 for p in primes if p < modulus)
    return math.gcd(modulus, product % modulus) > 1


def close_primes(modulus: int, rounds: int = FERMAT_ROUNDS) -> bool:
    """True when Fermat's method writes the modulus as (a - b)(a + b) with 1 < a - b within `rounds` steps."""
    if modulus < 9 or modulus % 2 == 0:
        return False
    a = math.isqrt(modulus)
    if a * a == modulus:
        return True
    a += 1
    for _ in range(rounds):
        square = a * a - modulus
        # Most non-squares are rejected by their residue mod 64 before the square root.
        if (0x0202021202030213 >> (square & 63)) & 1:
            b = math.isqrt(square)
            if b * b == square:
                return a - b > 1
        a += 1
    return False


def roca(modulus: int) -> bool:
    """True when the modulus lies in the subgroup 65537 generates modulo every ROCA prime (the RSALib fingerprint)."""
    if modulus < SMALL_PRIME_LIMIT:
        return False
    return all(modulus % prime in members for prime, members in _roca_subgroups())


def shared_primes(moduli) -> dict[int, set[int]]:
    """{modulus: other moduli it shares a prime with}, for distinct moduli, by product and remainder trees."""
    distinct = sorted(set(m for m in moduli if m > 1))
    if len(distinct) < 2:
        return {}
    tree = [distinct]
    while len(tree[-1]) > 1:
        level = tree[-1]
        tree.append([level[i] * level[i + 1] if i + 1 < len(level) else level[i] for i in range(0, len(level), 2)])
    remainders = tree[-1]
    for level in reversed(tree[:-1]):
        remainders = [_mod(remainders[i // 2], value * value) for i, value in enumerate(level)]
    suspects = [m for m, r in zip(distinct, remainders, strict=True) if math.gcd(r // m, m) > 1]
    found: dict[int, set[int]] = {}
    # The few moduli that share anything are paired exactly, which also separates a modulus whose two primes are
    # both shared (its batch GCD is the modulus itself).
    for index, first in enumerate(suspects):
        for second in suspects[index + 1:]:
            if math.gcd(first, second) > 1:
                found.setdefault(first, set()).add(second)
                found.setdefault(second, set()).add(first)
    return found


def _finding(rule, modulus, sources, **extra):
    severity, techniques, summary = RULES[rule]
    bits = modulus.bit_length()
    shown = sorted(sources)
    detail = f'RSA-{bits} key {key_id(modulus)} in {shown[0]}' + (f' and {len(shown) - 1} more' if len(shown) > 1
                                                                    else '')
    return dict(rule_id=rule, severity=severity, techniques=techniques, summary=summary, detail=detail, bits=bits,
                key=key_id(modulus), sources=shown[:20], **extra)


def assess(keys) -> dict[str, object]:
    """Check (modulus, source) pairs; returns dict(findings, checked, gaps).

    The same modulus seen in several places is one key. Factors are never part of the result."""
    places: dict[int, set[str]] = {}
    gaps, tiny, huge = [], set(), set()
    for modulus, source in keys:
        if not isinstance(modulus, int) or modulus < 1:
            continue
        if modulus.bit_length() < MIN_BITS:
            tiny.add(str(source))
            continue
        if modulus.bit_length() > MAX_BITS:
            huge.add(str(source))
            continue
        places.setdefault(modulus, set()).add(str(source))
    for kind, sources in ((f'under {MIN_BITS} bits are not keys and were', tiny), (f'over {MAX_BITS} bits were', huge)):
        if sources:
            shown = sorted(sources)
            gaps.append(f'RSA numbers {kind} not tested: in ' + ', '.join(shown[:5])
                        + (f' and {len(shown) - 5} more' if len(shown) > 5 else ''))
    moduli = sorted(places)
    if len(moduli) > MAX_MODULI:
        gaps.append(f'{len(moduli)} distinct RSA moduli: only the first {MAX_MODULI} were compared with each other')
    findings = []
    for modulus in moduli:
        if small_factor(modulus):
            findings.append(_finding('RSA_SMALL_FACTOR', modulus, places[modulus]))
            continue
        if close_primes(modulus):
            findings.append(_finding('RSA_CLOSE_PRIMES', modulus, places[modulus], fermat_rounds=FERMAT_ROUNDS))
        if roca(modulus):
            findings.append(_finding('RSA_ROCA', modulus, places[modulus]))
    sound = [m for m in moduli[:MAX_MODULI] if not small_factor(m)]
    for modulus, partners in sorted(shared_primes(sound).items()):
        findings.append(_finding('RSA_SHARED_PRIME', modulus, places[modulus],
                                 shares_with=sorted(key_id(p) for p in partners)[:20]))
    findings.sort(key=lambda f: (RANK.index(f['severity']), f['rule_id'], f['detail']))
    return dict(findings=findings, checked=len(moduli), gaps=gaps)
