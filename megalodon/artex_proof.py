"""Read an ARTEX 0.7.3 proof file, or the saved result of repeating one. Offline; nothing is run or sent.

A proof file holds the exact requests that showed a flaw, often with two scripts that repeat them. It is a
working attack on the system it names. This reader counts the requests and says whether the proof is complete.
It never returns a request's path, headers, parameters or body, or any part of a script, and it never unpacks
a ZIP to disk: the one JSON file it needs is read in memory, with a size limit.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import io
import json
import re

from .artex_findings import (
    MAX_EXPORT_BYTES, UNBOUND, ArtexInputError, _display, _record, _require, classify, load_playbook,
)

REPORT_SCHEMA = "megalodon-artex-proof-v1"
BUNDLE_SCHEMA = "artex.poc_bundle.v1"
MAX_PROOF_BYTES = 8 * 1024 * 1024       # one proof, unpacked
MAX_ZIP_BYTES = 32 * 1024 * 1024        # all the proofs in one ZIP, unpacked
MAX_ZIP_FILES = 20_000
MAX_PROOFS = 200
MAX_REQUESTS = 256                      # ARTEX writes at most 16

_PROOF_NAME = re.compile(r"(?:[^/\\]{1,200}/){0,3}poc\.json")
_READS_ONLY = frozenset({"GET", "HEAD", "OPTIONS"})
_TIME = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d{1,9})?(Z|[+-]\d\d:\d\d)")
_ORIGIN = re.compile(r"(https?)://([A-Za-z0-9.-]{1,253}|\[[0-9A-Fa-f:.]{2,45}\])(:\d{1,5})?/?", re.IGNORECASE)
# What a title may carry from an address: a name and password, a query, a named secret, or a long code.
_TITLE_SECRETS = ((re.compile(r"//[^/\s@]*@"), "//"), (re.compile(r"[?#][^\s?#]\S*"), "?[left out]"),
                  (re.compile(r"(?i)\b(token|key|pass(?:word|wd)?|secret|code|session)(\s*[=:]\s*)\S+"), r"\1\2[left out]"),
                  (re.compile(r"[A-Za-z0-9+=_.-]{24,}"), "[left out]"))

NO_PROOF = "No replayable proof"
_COMPLETE = {
    "executable": "Complete. The file says every request can be repeated as saved",
    "partial": "Partial. The file says some of it cannot be repeated as saved",
}
_VERDICTS = {
    "reproduced": "Still open when it was tested",
    "not_reproduced": "These exact requests no longer work. The flaw may still be there another way",
    "inconclusive": "Not tested. This is not a pass",
}
STORE = ("A proof file is a working attack on the system it names. Store it like a password: do not email it, "
         "put it in a chat or add it to a code repository, and delete copies you do not need.")
SEPARATE = ("This is what ARTEX recorded. MEGALODON did not test anything, and it does not count as MEGALODON's own "
            "proof that a flaw is fixed. `megalodon vulns` keeps that record separately.")
TEST_COPY = "A result from a test copy says nothing about the real site."
NO_ADDRESS = "Not given. ARTEX does not write the tested address in a result, so check that it was the real site"


def _json(raw: bytes) -> object:
    try:
        return json.loads(raw.decode("utf-8-sig"))
    except (ValueError, RecursionError):
        raise ArtexInputError("PROOF_JSON_INVALID") from None


def _kind(document: object) -> str | None:
    if type(document) is not dict:
        return None
    if "bundle" in document or "completeness" in document or str(document.get("schema")).startswith("artex.poc_bundle"):
        return "proof"
    return "replay" if "verdict" in document and "steps" in document else None


def _steps(document: dict) -> list[dict]:
    steps = document.get("steps") or []
    _require(type(steps) is list and all(type(step) is dict for step in steps), "PROOF_SHAPE")
    _require(len(steps) <= MAX_REQUESTS, "PROOF_TOO_MANY_REQUESTS")
    return steps


def _finding_id(document: dict) -> int | None:
    value = document.get("finding_id")
    return value if type(value) is int and 0 < value < 2 ** 63 else None


def _time(value: object) -> str | None:
    """A time as UTC to the minute. An unset or unreadable one is None, never a guess."""
    match = _TIME.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        return None
    try:
        when = datetime.fromisoformat(match[1] + match[2].replace("Z", "+00:00")).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None
    return when.strftime("%Y-%m-%d %H:%M UTC") if when.year >= 2000 else None


def _origin(value: object) -> str | None:
    """Scheme, host and port. Anything else in the field could be private, so the whole value is then left out."""
    match = _ORIGIN.fullmatch(value) if isinstance(value, str) else None
    return f"{match[1]}://{match[2]}{match[3] or ''}".lower() if match else None


def _title(value: object) -> str:
    text = value[:2000] if isinstance(value, str) else ""
    for pattern, kept in _TITLE_SECRETS:
        text = pattern.sub(kept, text)
    return _display(text)


def _changes(step: dict) -> bool:
    """The file's own flag, or any method other than one meant only to read."""
    method = step.get("method")
    return step.get("mutating") is True or not (isinstance(method, str) and method.upper() in _READS_ONLY)


def _proof(document: dict, book: dict, scripts_beside: bool = False) -> dict:
    bundle = document.get("bundle") if "bundle" in document else document
    _require(type(bundle) is dict, "PROOF_SHAPE")
    _require(bundle.get("schema") == BUNDLE_SCHEMA, "PROOF_VERSION_UNKNOWN")
    steps = _steps(bundle)
    record = _record({"severity": bundle.get("severity")}, name=bundle.get("title"),
                     vulnclass=bundle.get("vuln_class"), text="", assets=0, traffic=0)
    told = bundle.get("completeness")
    told = told if isinstance(told, str) else ""
    # A file that says it is complete and holds no request proves nothing.
    replayable = bool(steps) and told != "narrative_only"
    needed = bundle.get("parameters")
    needed = needed if type(needed) is list else []
    return {
        "finding_id": _finding_id(bundle), "title": _title(bundle.get("title")),
        "class": classify(record, book)[0] or "unclassified", "severity": record["severity"],
        "proof": _COMPLETE.get(told, "Not known. The file does not say whether it is complete")
        if replayable else NO_PROOF,
        "requests": len(steps),
        "requests_that_could_change_data": sum(map(_changes, steps)),
        "requests_not_repeatable_as_saved": sum(
            step.get("non_replayable") is True or step.get("body_truncated") is True for step in steps),
        "requests_with_a_weak_check": sum(step.get("weak_assertion") is True for step in steps),
        "values_you_would_have_to_supply": sum(
            type(item) is dict and item.get("required") is True for item in needed),
        "holds_attack_scripts": scripts_beside or any(bool(document.get(key)) for key in ("repro_py", "repro_sh")),
        "written_at": _time(bundle.get("generated_at")) or "Not given",
        "written_for": _origin(bundle.get("target_origin")) or "Not given",
    }


def _replay(document: dict) -> dict:
    verdict = document.get("verdict")
    _require(isinstance(verdict, str) and verdict in _VERDICTS, "REPLAY_VERDICT_UNKNOWN")
    steps = _steps(document)
    notes = []
    if verdict != "inconclusive" and not steps:
        notes.append("The file lists no requests behind this result.")
    if verdict == "not_reproduced" and any(step.get("error") for step in steps):
        notes.append("Some requests got no usable answer, which can look the same as a fix.")
    if verdict == "reproduced" and steps and all(step.get("weak_assertion") is True for step in steps
                                                 if step.get("passed") is True):
        notes.append("Every check that passed was a weak one, so look at it yourself.")
    if document.get("partial_traffic_sent") is True:
        notes.append("Some requests were sent before the test stopped.")
    return {
        "finding_id": _finding_id(document), "result": _VERDICTS[verdict], "artex_verdict": verdict,
        "tested_at": _time(document.get("verified_at")) or "Not given", "tested_address": NO_ADDRESS,
        "requests": len(steps), "requests_that_matched": sum(step.get("passed") is True for step in steps),
        "requests_that_could_change_data": sum(map(_changes, steps)),
        "notes": notes,
    }


def _zip_proofs(raw: bytes) -> list[tuple[bytes, bool]]:
    """Only the proof JSON from a ZIP, in memory, each with whether a script lies beside it. No other member is opened and nothing is written."""
    import zipfile
    import zlib
    found, total = [], 0
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            members = archive.infolist()
            _require(len(members) <= MAX_ZIP_FILES, "PROOF_ZIP_TOO_LARGE")
            _require(not any(item.filename.lower().endswith(".zip") for item in members), "PROOF_ZIP_NESTED")
            wanted = [item for item in members if _PROOF_NAME.fullmatch(item.filename)]
            _require(bool(wanted), "PROOF_NOT_IN_ZIP")
            _require(len(wanted) <= MAX_PROOFS, "PROOF_ZIP_TOO_LARGE")
            _require(len({item.filename for item in wanted}) == len(wanted), "PROOF_ZIP_INVALID")
            scripts = {item.filename.rpartition("/")[0] for item in members
                       if item.filename.lower().endswith((".py", ".sh"))}
            for item in wanted:
                _require(not item.flag_bits & 1, "PROOF_ZIP_ENCRYPTED")
                _require(item.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED), "PROOF_ZIP_INVALID")
                with archive.open(item) as handle:
                    data = handle.read(MAX_PROOF_BYTES + 1)      # what really unpacks, not the size it claims
                total += len(data)
                _require(len(data) <= MAX_PROOF_BYTES and total <= MAX_ZIP_BYTES, "PROOF_ZIP_TOO_LARGE")
                found.append((data, item.filename.rpartition("/")[0] in scripts))
    except ArtexInputError:
        raise
    except (zipfile.BadZipFile, zlib.error, EOFError, NotImplementedError, RuntimeError, OSError, ValueError,
            OverflowError, MemoryError):
        raise ArtexInputError("PROOF_ZIP_INVALID") from None      # the library's own message can hold a file name
    return found


def review(raw: bytes) -> dict | None:
    """A report on a proof file, a ZIP of them or a replay result. None means: not one of those, read it as an export."""
    _require(len(raw) <= MAX_EXPORT_BYTES, "EXPORT_TOO_LARGE")
    proofs, replays, source = [], [], "json"
    if raw[:2] == b"PK":
        source = "zip"
        documents = [(_json(data), scripts) for data, scripts in _zip_proofs(raw)]
        _require(all(_kind(document) == "proof" for document, _ in documents), "PROOF_SHAPE")
        book = load_playbook()
        proofs = [_proof(document, book, scripts) for document, scripts in documents]
    else:
        if not raw.removeprefix(b"\xef\xbb\xbf").lstrip().startswith(b"{"):
            return None
        document = _json(raw)
        kind = _kind(document)
        if kind is None:
            return None
        if kind == "proof":
            proofs = [_proof(document, load_playbook())]
        else:
            replays = [_replay(document)]
    return {
        "schema": REPORT_SCHEMA, "source": source, "file_sha256": hashlib.sha256(raw).hexdigest(),
        "proofs": proofs, "replay_results": replays,
        "warnings": ([STORE] if proofs else []) + [SEPARATE] + ([TEST_COPY] if replays else []),
        "binding": "UNBOUND", "advisory": UNBOUND,
        "network_access_performed": False, "requests_sent": 0, "scripts_run": 0, "files_written": 0,
        "action_status": "not_attempted",
    }


def html(report: dict, confinement: dict | None = None) -> str:
    """The same facts as one static page."""
    from html import escape

    def table(item: dict) -> str:
        rows = "".join(
            f'<tr><th scope="row">{escape(key.replace("_", " ").capitalize())}</th><td>'
            + escape("Not given" if value is None or value == "" else "Yes" if value is True else "No" if value is False
                     else " ".join(value) or "None" if type(value) is list else str(value)) + "</td></tr>"
            for key, value in item.items())
        return f"<section><table>{rows}</table></section>"

    parts = [f"<h2>Proof {number}</h2>{table(item)}" for number, item in enumerate(report["proofs"], 1)]
    parts += [f"<h2>Test result</h2>{table(item)}" for item in report["replay_results"]]
    state = confinement["state"] if confinement else "not requested"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ARTEX proof file | MEGALODON</title>
<style>
body{{margin:4vw auto;padding:0 4vw;max-width:60rem;background:#091922;color:#edf6fc;font:1rem/1.55 system-ui}}
footer{{color:#92e6d6;font-size:.9rem;margin-top:1.4rem}}section{{overflow:auto}}
table{{width:100%;border-collapse:collapse;text-align:left}}th,td{{padding:.6rem;border-bottom:1px solid #31505e;vertical-align:top}}
th{{width:45%;color:#c2d6e1}}.warn{{border-left:4px solid #ffb894;padding-left:1rem}}
</style></head><body><main>
<h1>What this ARTEX file holds</h1>
{"".join(f'<p class="warn">{escape(text)}</p>' for text in report["warnings"])}
{"".join(parts)}
<footer>Offline. No request was sent, no script was run and no file was unpacked. Read confinement: {escape(state)}</footer>
</main></body></html>"""
