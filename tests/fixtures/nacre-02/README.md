# NACRE-02 · DeltaReach indicator handover

`nacre-02-event.json` and `nacre-02-replay.csv` are copied unchanged from
MISP's [Synthetic Exercise World Format](https://github.com/MISP/Synthetic-Exercise-World-Format)
(`misp-exercise/examples/`, commit `b0db574`). They are licensed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) by the MISP Project
contributors. Nacre is a fictional planet. The event uses reserved
`.example` names and documentation addresses (198.51.100.0/24).

`tests/test_nacre_exercise.py` replays the flow rows through MEGALODON's
watchlist matching. The only change is made in memory, inside that test:
`to_ids` is set on the FLOW01 destination address, which is the exercise's
step where a partner stages a protection. The files on disk are not changed.
