"""Tell the owner that an assistant's request waits, through the alert destinations in the settings.

Run every minute by the `guardian-notify` job, not by the request itself: the assistant can neither delay it nor see
whether it worked. Each destination is told once about each request. One that did not accept the notice is told on the
next run, for as long as the request waits, whatever became of the others.

The notice says how many requests wait and until when. It never says what they target: an attacker may have written
that, and the owner has to read it beside its evidence before answering.
"""
from __future__ import annotations

from . import response_support as support
from .alerts import GUARDIAN_RULE, HostNotice

# Three attempts per destination take up to 25 seconds.
SECONDS = 30


def notice(waiting):
    count, until = len(waiting['requests']), support.moment(waiting['until'])
    return HostNotice(GUARDIAN_RULE, 'HIGH', support.moment(waiting['asked_at']), '', (),
                      f"{count} request{'' if count == 1 else 's'} waiting for your answer, until {until:%H:%M} UTC")


def run(desk, dispatcher, *, seconds=SECONDS):
    """Offer each destination the requests it was not told about, wait, and keep who accepted."""
    if dispatcher is None:
        return dict(action='notify', told={}, failed=[], note='Alerts are off in the settings, so nobody was told.')
    channels = {channel.destination.name: channel for channel in dispatcher.channels}
    untold = desk.untold(channels)
    for name, waiting in untold.items():
        channels[name].offer(notice(waiting))
    dispatcher.close(seconds)            # at once when there was nothing to send
    accepted = {name: waiting['requests'] for name, waiting in untold.items() if channels[name].stats['sent']}
    if accepted:
        desk.told(accepted)
    return dict(action='notify', told={name: len(ids) for name, ids in accepted.items()},
                failed=sorted(set(untold) - set(accepted)))
