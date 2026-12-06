"""Single source of truth for every status word shown in the HUD.

MEGALODON deliberately uses many narrow, truthful status vocabularies instead
of one collapsed "healthy/unhealthy" signal, because each check answers a
different question (executable presence is not process health is not data
coverage). That precision has a cost: the same English word ("unknown",
"not checked", "unavailable") means something different on different pages.
This module renders one glossary, grouped by what each check actually does,
so an operator can look a word up instead of guessing.

Groups tied to a real status vocabulary assert their labels cover every value
that vocabulary can produce. If a module adds or renames a status without
updating the matching group here, importing this module raises immediately
instead of letting the HUD and the glossary silently drift apart.
"""

from __future__ import annotations

from .capabilities import STATUSES as _CAPABILITY_STATUSES
from .readiness import STATUSES as _READINESS_STATUSES
from .runtime_status import STATUSES as _RUNTIME_STATUSES
from .tool_heartbeat import LIGHTS as _HEARTBEAT_LIGHTS
from .tool_installer import JOB_STATES as _JOB_STATES

GLOSSARY_ANCHOR_ID = "status-glossary"
PACKET_EVIDENCE_ANCHOR_ID = "packet-evidence-glossary"
_PACKET_EVIDENCE_HEADING = "Reading packet evidence"

# Each group: (heading, "where it appears", source vocabulary or None,
# tuple of (raw value or None, visible label, plain-English meaning)).
_GROUPS: tuple[tuple[str, str, frozenset[str] | None, tuple[tuple[str | None, str, str], ...]], ...] = (
    (
        "Executable presence", "Apps, Home", _READINESS_STATUSES,
        (
            ("executable_found", "Found candidate",
             "A known executable name was on the checked startup PATH. Installation method, version and compatibility are unverified."),
            ("not_found", "Not found",
             "Absent from that checked PATH; it may still exist elsewhere (a private install, a container, a different user)."),
            ("not_checked", "Not checked",
             "This app was not eligible for the executable-only startup check. No availability claim is possible."),
        ),
    ),
    (
        "Process & service state", "Apps, Home", _RUNTIME_STATUSES,
        (
            ("running", "Running",
             "A matching process name was observed at that moment. This does not prove the service is healthy or correctly configured."),
            ("not_running", "Not running",
             "No matching process name was found in this one-time snapshot."),
            ("not_applicable", "Not applicable",
             "Standalone tools have no expected background process, so its absence is not meaningful evidence."),
            ("not_checked", "Not checked",
             "The process list could not be read completely. This is never reported as “not running”."),
        ),
    ),
    (
        "Status light", "Apps", _HEARTBEAT_LIGHTS,
        (
            ("green", "Green",
             "The expected process or executable was observed. For the selected local model, a recent accepted response was recorded. Read the tool's detail; green is not a safety score."),
            ("amber", "Amber",
             "Setup or response verification needs attention. A service may be stopped, a model may be unavailable, or an installed selected model may need its response verified."),
            ("red", "Red", "Not installed."),
            ("grey", "Grey",
             "A check is pending, a local-model request is working, or status could not be determined. Grey does not establish readiness."),
        ),
    ),
    (
        "Install / start action", "Apps", _JOB_STATES,
        (
            ("idle", "Idle", "No install or start command has been run yet."),
            ("running", "Running", "The authorized command is currently executing."),
            ("succeeded", "Succeeded",
             "The command finished. Its effect is confirmed separately by the next status-light check, not by this state."),
            ("failed", "Failed",
             "The command exited with an error. The app card shows a terminal alternative when one exists."),
        ),
    ),
    (
        "MEGALODON support level", "Apps", _CAPABILITY_STATUSES,
        (
            ("implemented", "Implemented", "MEGALODON has a working data path for this tool."),
            ("optional", "Optional", "Supported, but not enabled by default."),
            ("evaluation_only", "Evaluation only", "A path exists but is unverified."),
            ("contract_only", "Contract only", "A data contract is defined; no importer exists yet."),
            ("manual_only", "Manual only", "Runs as a separate companion; MEGALODON does not import its results."),
            ("guest_only", "Guest only", "Available through a guest environment, not natively."),
            ("proposed", "Proposed", "Planned; not implemented."),
            ("unsupported", "Unsupported", "No path exists on this platform."),
        ),
    ),
    (
        "Data source & ingestion", "Home, Findings, Evidence", None,
        (
            (None, "Connected", "A selected audit store passed its bounded read check."),
            (None, "Not configured", "No data file was selected when this HUD started."),
            (None, "Running / Completed / Incomplete / Failed",
             "An ingestion receipt's own outcome. A completed receipt describes stored work, not sensor liveness."),
            (None, "Reconciliation required",
             "The receipt could not be reconciled with its source. Its events are excluded from Traffic and Findings until that is resolved."),
        ),
    ),
    (
        _PACKET_EVIDENCE_HEADING, "Traffic, Findings", None,
        (
            (None, "Saved packet metadata",
             "The view contains saved record fields, such as endpoints, time and reported bytes. "
             "It does not establish native protocol dissection or display packet contents."),
            (None, "Stale snapshot · current evidence unverified",
             "These are last-returned records. Their current availability and the recording's current state are not established."),
            (None, "No matched managed receipt · coverage unknown",
             "The saved record has no matching managed recording receipt in this view. Session counts cannot be attached to it."),
            (None, "Recording running · final receipt pending",
             "The recording has not provided a terminal ingestion outcome. Counts may change or remain unknown."),
            (None, "Receipt counters unknown · coverage unverified",
             "At least one required receipt counter is unavailable. Unknown is not zero."),
            (None, "Packet drops reported",
             "The recording session reports lost packets. The count covers the session across its segments, not this packet or conversation."),
            (None, "Metadata rows skipped",
             "MEGALODON reports skipped metadata rows during the session. This does not establish that the capture interface dropped packets."),
            (None, "Packet drops and skipped metadata reported",
             "Both limitations were reported. They measure different things; do not combine them into one loss rate."),
            (None, "Ingestion failed · coverage unverified",
             "A recorded ingestion error or interruption ended the run. Retained records do not establish what was missed."),
            (None, "Ingestion incomplete · coverage unverified",
             "The ingestion run reached its recorded limit. The retained records do not establish complete coverage."),
            (None, "No drops or skipped metadata reported · full coverage unverified",
             "The matched receipt reports zero for both counts. That is not proof that all network traffic was visible or retained."),
            (None, "Bounded conversation",
             "Only returned packets matching the recorded run, segment, interface and endpoints are shown within the selected time window. "
             "An absent reply remains unknown; timestamp order does not prove cause or intent."),
            (None, "Recorded finding severity",
             "A label saved with an observation, not a safety score or proof of malicious activity."),
            (None, "Local knowledge · context only",
             "A general reference can help interpret terms. It does not establish relevance to the event, identity, intent or permission to act."),
        ),
    ),
    (
        "Traffic availability & quality", "Traffic", None,
        (
            (None, "Available / Unavailable", "Whether any qualified metadata exists for the current window."),
            (None, "Degraded",
             "Some returned data was truncated, or an ingestion run behind it did not finish cleanly."),
            (None, "Unknown (quality)",
             "No degradation was detected. This is a different “unknown” from an unchecked presence or service "
             "state above — it means nothing wrong was found, not that the check was skipped."),
        ),
    ),
)

_CALLOUT = (
    "<strong>The same word means different things in different places.</strong> "
    "“Unknown” and “not checked” almost always mean the check could not answer the question, "
    "never a hidden bad result. The one exception is Traffic’s <strong>quality: unknown</strong> above, "
    "which means no problem was detected — read every status next to its label, not on its own."
)

_AI_NOTE = (
    "Local AI status describes the selected installed Ollama model on this PC. Model availability means its "
    "local identity checks passed; a recent accepted response is a separate observation. Pending checks, "
    "timeouts and setup failures have their own messages. Read the result and check time together. "
    "These observations never establish a network or host security finding."
)


def _validate() -> None:
    for heading, _where, vocabulary, terms in _GROUPS:
        if vocabulary is None:
            continue
        covered = {value for value, _label, _meaning in terms if value is not None}
        if covered != set(vocabulary):
            raise AssertionError(
                f"status glossary group {heading!r} covers {sorted(covered)} "
                f"but its source vocabulary is {sorted(vocabulary)}"
            )


_validate()


def _escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _render_group(heading: str, where: str, terms: tuple[tuple[str | None, str, str], ...]) -> str:
    rows = "".join(
        f"<div><dt>{_escape(label)}</dt><dd>{_escape(meaning)}</dd></div>"
        for _value, label, meaning in terms
    )
    anchor = f' id="{PACKET_EVIDENCE_ANCHOR_ID}" tabindex="-1"' if heading == _PACKET_EVIDENCE_HEADING else ""
    return (
        f'<div class="status-glossary-group"><h4{anchor}>{_escape(heading)} '
        f'<span class="status-glossary-where">— {_escape(where)}</span></h4><dl>{rows}</dl></div>'
    )


def _render() -> str:
    groups_html = "".join(_render_group(heading, where, terms) for heading, where, _vocab, terms in _GROUPS)
    return (
        f'<div class="status-glossary" id="{GLOSSARY_ANCHOR_ID}">{groups_html}'
        f'<div class="status-glossary-group"><h4>Local AI status <span class="status-glossary-where">'
        f'— Local AI control</span></h4><p>{_AI_NOTE}</p></div>'
        f'</div><div class="status-glossary-callout">{_CALLOUT}</div>'
    )


STATUS_GLOSSARY_HTML = _render()

STATUS_GLOSSARY_CSS = """
.status-glossary { display: grid; gap: 16px; margin: 14px 0; }
.status-glossary-group h4 { margin: 0 0 6px; font-size: .84rem; color: var(--text); }
.status-glossary-where { color: var(--muted); font-size: .68rem; font-weight: 600; text-transform: none; }
.status-glossary-group dl { display: grid; gap: 6px; margin: 0; }
.status-glossary-group dl > div { display: grid; grid-template-columns: minmax(120px, .32fr) minmax(0, 1fr); gap: 4px 10px; }
.status-glossary-group dt { color: var(--cyan); font-size: .74rem; font-weight: 800; }
.status-glossary-group dd { margin: 0; color: var(--muted); font-size: .76rem; line-height: 1.5; }
.status-glossary-group > p { margin: 0; color: var(--muted); font-size: .78rem; line-height: 1.5; }
.status-glossary-callout { margin-top: 14px; padding: 12px 14px; border-left: 3px solid var(--amber); background: rgba(255, 209, 102, .045); font-size: .8rem; line-height: 1.55; }
@media (max-width: 560px) { .status-glossary-group dl > div { grid-template-columns: 1fr; } }
"""
