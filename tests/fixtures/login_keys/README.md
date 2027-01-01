# Made-up computers for the key check

`cases.json` was written, with the answers it expects, before the check itself. Each case is a small computer: accounts
(number, home, shell), files, and a sign-in log. `keys` lists each account, key and what is known of its last use, `closed`
the keys that are listed but do not open the account now, and `alarms` what should be raised.

No real key is here. A name in braces, such as `{laptop}`, stands for a public key that the test builds from that name.
The private keys of `private` are built the same way while the test runs, and open nothing. Nothing here came from a real
computer.
