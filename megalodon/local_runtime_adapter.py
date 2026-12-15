"""Request shapes for local runtimes that speak the OpenAI chat API.

This covers the ``llama-cpp`` and ``openai-local`` runtimes. It permits exactly two requests: a bodyless model
list, and one chat completion that carries the fixed READY prompt. It grants no generation authority: the release
fence in ``local_model_runtime`` is not consulted or changed here, and every ordinary model call still refuses.

Nothing here opens a socket. ``ai_provider._request`` owns the locks, deadline, framing limits and error mapping;
this module only says which requests are allowed and to which literal loopback port.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
import re
import socket

from .config import AI_RUNTIMES, AISettings, runtime_port, valid_model_name
from . import qwen_advisory as transport


MODELS_PATH = "/v1/models"
CHAT_PATH = "/v1/chat/completions"
# The one prompt and the longest wait this module will ever allow. They are compiled in here, not taken from the
# caller, so a call object built anywhere else cannot widen them. ``ai_provider`` holds the same two values for
# the Ollama check; a test keeps them equal.
READY_PROMPT = "Reply with exactly READY and nothing else. Do not add punctuation."
READY_MAX_SECONDS = 300
# Integer facts a server may report about a loaded model. They feed the fingerprint only.
_META_KEYS = ("n_ctx_train", "n_embd", "n_params", "n_vocab", "size")


class AdapterError(ValueError):
    """Carries one of the provider error codes; ``ai_provider`` re-raises it as its own error type."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def is_adapter(settings) -> bool:
    return type(getattr(settings, "provider", None)) is str and settings.provider != "ollama"


def validate(settings: AISettings) -> int:
    """Return the runtime's loopback port, or refuse the settings as a policy rejection."""
    try:
        port = runtime_port(settings.provider, settings.endpoint)
    except ValueError:
        raise AdapterError("POLICY_REJECTION") from None
    if (settings.provider == "ollama" or not valid_model_name(settings.model)
            or type(settings.model_digest) is not str or re.fullmatch(r"[a-f0-9]{64}", settings.model_digest) is None
            or type(settings.timeout_seconds) is not int or not 1 <= settings.timeout_seconds <= 1800
            or settings.compute_mode not in ("cpu", "auto")):
        raise AdapterError("POLICY_REJECTION")
    return port


def _encoded(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def chat_payload(model: str, prompt: str) -> dict:
    return dict(model=model, messages=[dict(role="user", content=prompt)], stream=False, temperature=0,
                max_tokens=32)


class _PortLoopbackConnection(transport._LiteralLoopbackHTTPConnection):
    """The literal-loopback connection, for one validated port other than Ollama's."""

    def __init__(self, port: int, *, timeout: float) -> None:
        if type(port) is not int or not 1024 <= port <= 65535 or port == transport.LOOPBACK_PORT:
            raise OSError("literal loopback policy violation")
        super().__init__(transport.LOOPBACK_HOST, port, timeout=timeout)
        self._literal_port = port

    def connect(self) -> None:
        if self.host != transport.LOOPBACK_HOST or self.port != self._literal_port:
            raise OSError("literal loopback policy violation")
        if self._abort_requested.is_set():
            raise OSError("literal loopback connection aborted")
        connection = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._transport_socket = connection
        try:
            connection.settimeout(self.timeout)
            if self._abort_requested.is_set():
                raise OSError("literal loopback connection aborted")
            connection.connect((transport.LOOPBACK_HOST, self._literal_port))
            if self._abort_requested.is_set():
                raise OSError("literal loopback connection aborted")
        except BaseException:
            if self.sock is connection:
                self.sock = None
            connection.close()
            if self._transport_socket is connection:
                self._transport_socket = None
            raise
        self.sock = connection


@dataclass(frozen=True)
class RuntimeCall:
    """One operator-requested exchange with an adapter runtime: which port, and which requests it may send."""

    provider: str
    port: int
    model: str | None = None

    def allowed(self, path, method, body, timeout) -> bool:
        if (self.provider not in AI_RUNTIMES or self.provider == "ollama" or type(path) is not str
                or type(method) is not str or (body is not None and type(body) is not bytes)
                or type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout <= 0):
            return False
        if (path, method, body) == (MODELS_PATH, "GET", None):
            return timeout <= 3
        return (self.model is not None and valid_model_name(self.model) and (path, method) == (CHAT_PATH, "POST")
                and body == _encoded(chat_payload(self.model, READY_PROMPT)) and timeout <= READY_MAX_SECONDS)

    def connection(self, timeout: float) -> _PortLoopbackConnection:
        return _PortLoopbackConnection(self.port, timeout=timeout)

    @staticmethod
    def metadata(path) -> bool:
        return path == MODELS_PATH

    def chat_body(self) -> bytes:
        return _encoded(chat_payload(self.model, READY_PROMPT))


def fingerprint(provider: str, row: dict) -> tuple[str, int]:
    """A digest of what the server reports about one model, and its reported size (0 when not reported).

    This is not a digest of the model file. It changes when the reported name or size facts change, which lets a
    saved choice notice a swapped model, but it cannot show which bytes the server has loaded.
    """
    meta = row.get("meta") if type(row.get("meta")) is dict else {}
    facts = {key: meta[key] for key in _META_KEYS if type(meta.get(key)) is int and 0 <= meta[key] <= 2 ** 62}
    digest = hashlib.sha256(_encoded(dict(provider=provider, id=row["id"], meta=facts))).hexdigest()
    size = facts.get("size", 0)
    return digest, size if 0 < size <= 2 ** 50 else 0


def catalog_rows(provider: str, value) -> list[dict]:
    """Rows in the shape the installed-model list uses. Names the model grammar refuses are left out."""
    if type(value) is not dict or type(value.get("data")) is not list or len(value["data"]) > 256:
        raise AdapterError("INVALID_RESPONSE")
    rows, seen = [], set()
    for row in value["data"]:
        if type(row) is not dict:
            raise AdapterError("INVALID_RESPONSE")
        name = row.get("id")
        if not valid_model_name(name):
            continue
        if name in seen:
            raise AdapterError("INVALID_RESPONSE")
        seen.add(name)
        digest, size = fingerprint(provider, row)
        rows.append(dict(name=name, digest=digest, size_bytes=size))
    return sorted(rows, key=lambda item: item["name"])


def match(rows: list[dict], model: str, expected_digest: str) -> None:
    found = [row for row in rows if row["name"] == model]
    if len(found) != 1:
        raise AdapterError("MODEL_MISSING")
    if found[0]["digest"] != expected_digest:
        raise AdapterError("MODEL_MISMATCH")


def ready_reply(value, model: str) -> str:
    """The assistant text of one finished, non-streamed chat completion that names ``model`` as its source.

    The model lists read before and after the chat show the selected model is still offered; only the reply's own
    ``model`` field says which model answered. A reply naming another model, or none, is refused.
    """
    choices = value.get("choices") if type(value) is dict else None
    if (type(model) is not str or type(value.get("model")) is not str or value["model"] != model
            or type(choices) is not list or len(choices) != 1 or type(choices[0]) is not dict):
        raise AdapterError("INVALID_RESPONSE")
    message = choices[0].get("message")
    if (choices[0].get("finish_reason") != "stop" or type(message) is not dict
            or message.get("role") != "assistant" or type(message.get("content")) is not str
            or message.get("tool_calls")):
        raise AdapterError("INVALID_RESPONSE")
    return message["content"]
