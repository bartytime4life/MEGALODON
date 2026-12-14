"""The closed list of local model families a model ID may name.

A family is listed here only together with a pinned entry in the download
catalog (``model_library.CATALOG``). Listing a family grants nothing by
itself: every model use still stops at the release fence in
``local_model_runtime``, and the owner binding record still accepts only its
own alias grammar. An unlisted family is refused.
"""
from __future__ import annotations

import re

FAMILIES = ("qwen", "phi")
MODEL_ID_PATTERN = r"local:(?:" + "|".join(FAMILIES) + r")-[A-Za-z0-9._-]{1,96}"
_MODEL_ID = re.compile(MODEL_ID_PATTERN)


def family_of(value):
    """Return the listed family a model ID names, or None."""
    if type(value) is not str or _MODEL_ID.fullmatch(value) is None:
        return None
    return value[len("local:"):].split("-", 1)[0]


def valid_model_id(value) -> bool:
    return family_of(value) is not None


def catalog_family(catalog_id):
    """Return the listed family a download catalog entry belongs to, or None."""
    if type(catalog_id) is not str:
        return None
    for family in FAMILIES:
        if re.fullmatch(family + r"[0-9][a-z0-9-]*", catalog_id):
            return family
    return None
