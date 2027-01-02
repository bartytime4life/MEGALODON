# Made-up results for the map from your network to root

`cases.json` was written, with the answers it expects, before the map itself. Each case holds made-up results of three
checks: open doors, who can become root, and keys that open this computer. `null` is a check that never ran, and `age` is
how many hours ago one ran, where that matters.

`rows` lists the ways in, each with its level, port, program, account and what that account gets of root. `first` counts
the ways to close first. `gaps` says that a step is not known, so the map must not read as a clean result.

Nothing here came from a real computer.
