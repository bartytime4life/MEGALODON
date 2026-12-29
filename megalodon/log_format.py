"""Whether a log was read, or only opened.

A review skips a line it does not understand. When that is an odd line among many, nothing is lost. When it is every
line, because the server writes another format, a review without findings says nothing at all, and must not look like a
quiet day. ``FormatWatch`` counts the lines whose form was not known and says so in one sentence; it decides nothing
else. It never repeats what a line says: that can be a visitor's own words.
"""
from __future__ import annotations

from collections import deque

# The share is taken over the log's end: a server that changed its format last night still has a month of lines in the
# old one, and it is the new ones that go unread.
RECENT_LINES = 200
# So many unknown lines at the end, and this share of it, before a log that is otherwise read is called unread.
LEAST_UNKNOWN = 5
SHARE = 4           # one in four


class FormatWatch:
    def __init__(self) -> None:
        self.known = 0
        self.unknown = 0
        self._recent: deque[bool] = deque(maxlen=RECENT_LINES)

    def add(self, known: bool) -> None:
        if known:
            self.known += 1
        else:
            self.unknown += 1
        self._recent.append(known)

    def unread(self, formats: str) -> str | None:
        """What to tell the owner, or None where the log was read (or holds nothing yet)."""
        if not self.unknown:
            return None
        if not self.known:
            return (f"this log was not understood: none of its {self.unknown} lines is in a form that is read "
                    f"({formats}, with a time that can be used), so what it holds was not reviewed")
        unknown = len(self._recent) - sum(self._recent)
        if unknown < LEAST_UNKNOWN or unknown * SHARE < len(self._recent):
            return None
        return (f"this log was only partly understood: {unknown} of its last {len(self._recent)} lines are not in a "
                f"form that is read ({formats}, with a time that can be used), so what they hold was not reviewed")
