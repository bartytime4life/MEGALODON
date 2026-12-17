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

Evidence covered: the fixture tests in `tests/test_crypto_inventory.py`. Every
key and certificate there is assembled from synthetic numbers.
