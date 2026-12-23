"""Find model text that claims more absence than any check can show.

A local model sees a small packet: one technique, a few counts, an aggregate
projection. Its note may restate that packet, never widen it. "No malware",
"the host is not compromised" and "this is definitely a false positive" are
claims about the whole machine or the whole class, and nothing in a packet can
support them (after ARTEX #1728, which audits such universal negation claims
before an agent stores them).

`overbroad` returns the first such phrase, or None. A phrase that the given
material itself contains is allowed, as with the other note checks: a note may
repeat what it was given. Only the wording is checked: the module never decides
whether a claim is true.
"""
from __future__ import annotations

import re

# What a claim of absence is about: harm or its signs.
_HARM = (r"(?:malware|viruse?s?|threats?|intrusions?|intruders?|compromises?|attacks?|attackers?|infections?"
         r"|backdoors?|rootkits?|exploitation|exploits?|breach(?:es)?|hack(?:s|ing)?|vulnerabilit(?:y|ies)"
         r"|malicious\s+(?:activity|traffic|behaviou?r|code|software|files?|connections?)"
         r"|suspicious\s+(?:activity|traffic|behaviou?r|connections?)|danger|risks?)")
_SUBJECT = (r"(?:host|machine|system|computer|pc|server|network|device|endpoint|traffic|connection|file|process"
            r"|activity|everything|it|this|that|you)")
_ABSOLUTE = r"(?:completely\s+|totally\s+|entirely\s+|fully\s+|definitely\s+|certainly\s+|clearly\s+|perfectly\s+)?"
_STATE = (r"(?:safe|secure|clean|benign|harmless|uncompromised|unaffected|protected|fine|ok(?:ay)?"
          r"|not\s+(?:been\s+)?(?:compromised|infected|hacked|breached|attacked|vulnerable|exploitable|at\s+risk"
          r"|malicious|a\s+(?:real\s+)?(?:threat|concern|problem)))")
_PATTERNS = (
    # "no malware", "zero threats", "no sign of compromise", "without any attack".
    re.compile(r"\b(?:no|zero|without\s+any|absence\s+of|free\s+(?:of|from))\s+(?:(?:signs?|evidence|trace|"
               r"indication)s?\s+of\s+(?:an?\s+|any\s+)?)?(?:real\s+|actual\s+|known\s+|active\s+)?" + _HARM + r"\b",
               re.IGNORECASE),
    # "the host is safe", "this traffic is completely benign", "you are not compromised".
    re.compile(r"\b" + _SUBJECT + r"\s+(?:is|are|was|were|looks?|appears?|seems?|remains?|has|have)\s+(?:to\s+be\s+)?"
               + _ABSOLUTE + _STATE + r"\b", re.IGNORECASE),
    # "poses no threat", "is not a threat", "nothing malicious", "nothing to worry about", "all clear".
    re.compile(r"\b(?:poses?\s+no|is\s+not\s+an?|are\s+not)\s+(?:real\s+|actual\s+)?(?:threat|risk|danger|concern)"
               r"|\bnothing\s+(?:malicious|suspicious|dangerous|harmful|wrong|bad|to\s+worry\s+about)"
               r"|\bno\s+(?:need|reason)\s+(?:to\s+worry|for\s+concern)|\ball\s+clear\b|\bsafe\s+to\s+ignore\b",
               re.IGNORECASE),
    # "ruled out", "cannot be an attack", "is definitely a false positive".
    re.compile(r"\b(?:ruled\s+out|cannot\s+(?:be|have\s+been)\s+(?:an?\s+)?(?:attack|malicious|compromised|threat)"
               r"|(?:is|was|are)\s+(?:definitely|certainly|clearly|surely|just|only|simply)\s+(?:an?\s+)?"
               r"(?:false\s+positive|false\s+alarm|benign|harmless|nothing))\b", re.IGNORECASE),
)


def overbroad(text: str, given: str = "") -> str | None:
    """The first phrase in `text` that claims absence of harm beyond what was checked, unless `given` has it."""
    if type(text) is not str:
        return None
    flat = " ".join(text.split())
    known = " ".join(given.split()).casefold() if type(given) is str else ""
    for pattern in _PATTERNS:
        for found in pattern.finditer(flat):
            phrase = found.group(0)
            if phrase.casefold() not in known:
                return phrase
    return None
