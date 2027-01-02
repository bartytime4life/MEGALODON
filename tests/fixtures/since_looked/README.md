# Made-up runs for "Since you last looked"

`cases.json` was written, with the answers it expects, before the code it tests. Each case is a few made-up check results from before and after the moment somebody said "I have looked".

`expect` names what each list must hold, as `check:rule@place`. A list that is not named must be empty. `quiet` is the checks that ran in full and have nothing new, `partly` the ones that could not read everything, `not_checked` the ones that did not run since, and `never` the ones that never ran. Nothing in it comes from a real computer.
