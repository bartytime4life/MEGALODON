# Crypto inventory: what the host relies on, and its IR 8547 era

`megalodon crypto inventory` lists the host's public-key and protocol
cryptography, read-only, and labels each item with its era under the final
[NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) (October 27, 2026). It
addresses [#1422](https://github.com/bartytime4life/MEGALODON/issues/1422).

```bash
megalodon crypto inventory
megalodon crypto inventory --cert /path/to/certificate.pem
```

## Sources

* SSH host public keys (`/etc/ssh/ssh_host_*_key.pub`): type and size.
* Effective sshd `KexAlgorithms`, `Ciphers`, `MACs`, `HostKeyAlgorithms` and
  `PubkeyAcceptedAlgorithms`, read by the same sshd_config reader as
  [hardening review](hardening-review.md). An unset keyword is OpenSSH's
  built-in default, which depends on its version and is not read. A list
  starting with `+`, `-` or `^` changes that default and is marked so.
* The system crypto policy (`/etc/crypto-policies/config` and
  `state/current`).
* APT and RPM signing keys: algorithm, size, creation and expiry. Expiry comes
  from the newest self-certification before the first subkey. A certification
  that names another key as its issuer is skipped. Signatures are not verified.
* Certificates named by nginx `ssl_certificate`, Apache `SSLCertificateFile`
  and Let's Encrypt `live/*/cert.pem`, and any given with `--cert`: key
  algorithm and size, signature algorithm, subject and expiry.

Each item records the supplying component, its observed use, the algorithm and
size, the era and its source edition, and expiry, each separately.

## Weak RSA keys: factoring from the public number

Every RSA modulus the inventory reads is also tested with four published
number-theory checks: SSH host keys, APT and RPM signing keys, and every
certificate in a configured or `--cert` file, chain included. Matches are
listed under `findings`, and the command exits 1 when there is one.
`megalodon crypto keys PATH...` runs the same tests on any files or folders:

```bash
megalodon crypto keys /etc/ssl/certs ~/.ssh/authorized_keys ~/.ssh/known_hosts
megalodon crypto keys /srv/collected-device-certificates/
```

It reads OpenSSH public key lines, including `authorized_keys` lines with
options and `known_hosts` lines. It also reads PEM `CERTIFICATE`,
`PUBLIC KEY` and `RSA PUBLIC KEY` blocks, DER certificates and public keys, and
OpenPGP public keyrings, armoured or binary and subkeys included. It exits 0 when
no test applies, 1 when one does and 2 when it cannot run. Nothing read is
passed in silence. Each of these is a gap:

* a key block or line that cannot be decoded;
* an `ssh-rsa` line whose key is not RSA;
* the number of files that held no key read here, such as a Java keystore;
* a number under 64 bits, or over 16,384 bits (Fermat's walk would stall on a
  huge one).

| Rule | Severity | Test | Source |
|---|---|---|---|
| `RSA_SHARED_PRIME` | CRITICAL | Two different moduli have a common prime: their GCD factors both. Every modulus read in one run is compared with every other at once, using Bernstein's product and remainder trees. | Heninger, Durumeric, Wustrow, Halderman, "Mining Your Ps and Qs", USENIX Security 2012 |
| `RSA_CLOSE_PRIMES` | CRITICAL | Fermat's method writes N = a² − b² = (a − b)(a + b) within 1,000 steps from ⌈√N⌉, which means the primes are very close together. | CVE-2022-26320 (Bock 2022) |
| `RSA_SMALL_FACTOR` | CRITICAL | A prime below 2¹⁶ divides N. This is tested with one GCD against the product of those primes. | A damaged or non-RSA number |
| `RSA_ROCA` | HIGH | For every prime r from 3 to 167, N mod r is in the subgroup that 65537 generates mod r. This is the fingerprint of the Infineon RSALib generator. Keys of 512 to 2,048 bits can be factored in CPU-hours to CPU-years. Larger keys are not known to be practical to factor, but they come from the same flawed generator. | CVE-2017-15361 (Nemec et al., CCS 2017) |

How to read the result:

* **No factor is ever shown.** A finding names a key only by `rsa:` and the
  first 16 bytes of the SHA-256 of its public modulus. `RSA_SHARED_PRIME` also
  lists the partner keys the same way.
* **The same key in two places is one key.** The modulus is the same, so no
  prime is "shared". Shared primes are found only among the keys read in one
  run, so read related keys together, for example all device certificates
  collected from one product line.
* **A clean result is not proof** that a key was well generated. It means none
  of the four tests applies. A random sound modulus passes the ROCA test with
  negligible probability.
* **Cost.** 1,024 moduli of 2,048 bits take about 2 seconds, and at most 4,096
  distinct moduli are compared in one run (more is a gap). The 82 RSA roots of
  an Ubuntu 24.04 trust store take about half a second, with no findings. Big
  integer division uses Burnikel and Ziegler's recursive method, because plain
  CPython division is quadratic.
* **Private keys stay closed.** A file is not read when its name, or the name
  of the file a link points to, ends in `.key`, `.p12`, `.pfx`, `.p8` or
  `.pk8`, or contains `PRIVATE`. A file that holds a `PRIVATE KEY` armour header is
  read only far enough to see the marker, nothing in it is decoded, and it is
  reported as a gap. To test private keys inside firmware, use
  [firmware keys](firmware-keys.md).

## Era labels (closed set)

| Label | Meaning |
|---|---|
| `deprecated_2030_disallowed_2035` | RSA, DSA and finite-field DH of 2048 bits or more, ECDSA and ECDH of 224 bits or more, EdDSA, X25519 and X448. The final report deprecates every approved strength after 2030 and disallows it after 2035. |
| `below_112_bits` | Quantum-vulnerable and under 112-bit strength (for example RSA-1024, DSA-1024, group1 DH): outside the transition tables and already not approved. |
| `post_quantum_hybrid` | An SSH key exchange that combines a post-quantum algorithm, such as `mlkem768x25519-sha256`. |
| `not_affected` | AES, ChaCha20-Poly1305, SHA-2 MACs and ML-DSA, ML-KEM or SLH-DSA keys. |
| `unknown` | Not recognised, for example `3des-cbc`. No label. |
| `abstained` | The use is unknown (a certificate given with `--cert`), or the value is a default that is not read. No label. |

A label describes what was read. It does not establish compliance, and expiry
is never folded into it.

## Boundaries

* **No private key is opened.** Only `.pub` files, keyrings and certificate
  files are read. A path ending in `.key` or naming a private key is refused.
  Of a certificate file, only its `CERTIFICATE` blocks are decoded.
* **Configuration, not the wire.** What a running service presents is not
  checked. A certificate a configuration names but that is missing is a gap.
* **Unreadable or malformed inputs are gaps.**

Evidence covered: the fixture tests in `tests/test_crypto_inventory.py` and
`tests/test_rsa_weakness.py`. Every key and certificate there is assembled from
synthetic numbers. The weakness tests build keys from seeded random primes,
each with one deliberate flaw: a prime shared by two keys, a modulus whose two
primes are both shared, primes 2²⁰⁰ apart, a factor of 257, and RSALib-form
primes. Other cases cover a short binary keyring, an RSA subkey under an
Ed25519 key, armour after 5,000 bytes, undecodable blocks, oversized and tiny
numbers, a link to a `.p12` file, and the remainder tree with recursive
division forced at every level. Sound keys are the negative control, and 2,000 random 2,048-bit numbers
are the ROCA control. The `public-keys` target in
[parser fuzzing](parser-fuzzing.md) covers the file reader.
