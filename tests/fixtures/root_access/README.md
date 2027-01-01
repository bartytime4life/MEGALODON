# Made-up computers for `megalodon access`

`cases.json` was written, with the answers it expects, before the check it tests. Each case is one small made-up
computer: accounts, groups, password fields, sudo rules and a few files. No real account, rule or password hash is in it.

`ways` is every way to root the check must list, as `[id, judgement]`. `alarms` is the ids it must raise as findings.
Anything else listed or raised is a failure.
