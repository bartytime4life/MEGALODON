"""The call a role use would make: admitted against a binding, then sent on the existing Ollama path."""
import json
from pathlib import Path

import pytest

from megalodon import ai_provider, local_model_runtime, model_bindings, role_runtime, role_uses
from megalodon.config import AISettings

ROOT = Path(__file__).resolve().parents[1]
FENCE = "OWNER_MODEL_BINDING_NOT_RECORDED"
CHOICE = {"model": "qwen2.5:7b", "model_digest": "a" * 64}
SAVED = {"explain": CHOICE, "search": CHOICE, "long_read": CHOICE}
SETTINGS = AISettings(enabled=True, model="other:1b", model_digest="f" * 64, keep_warm=True)
BOUND = dict(
    schema=model_bindings.SCHEMA, role="explain", status="BOUND", adapter="ollama", model="qwen2.5:7b",
    model_digest="a" * 64, prompt_version=role_uses.PROMPT_VERSION, use_schema=role_uses.SCHEMA,
    evidence=[dict(kind=kind, sha256="b" * 64) for kind in model_bindings.EVIDENCE_KINDS])
SUBJECTS = (("technique", "PORT_SCAN"), ("label", "green"), ("manual", "model files"),
            ("report", {"section": "findings", "counts": dict(CRITICAL=0, HIGH=2, MEDIUM=1, LOW=0, INFO=5)}))


@pytest.fixture
def no_provider(monkeypatch):
    monkeypatch.setattr(ai_provider, "generate", lambda *a, **k: pytest.fail("the provider was asked"))


@pytest.fixture
def unfenced(monkeypatch):
    monkeypatch.setattr(local_model_runtime, "binding_failure", lambda: None)


@pytest.mark.parametrize(("use", "subject"), SUBJECTS)
def test_fenced_call_returns_the_written_answer_and_the_fence_reason(no_provider, monkeypatch, use, subject):
    monkeypatch.setattr(model_bindings, "BOUND", (BOUND,))
    result = role_runtime.ask(use, subject, SAVED, SETTINGS)
    assert result["reason"] == FENCE and result["held"] is True and result["written"]
    assert result["generated"] is None and result["provider_request_performed"] is False
    assert result == role_uses.answer(use, subject, SAVED)


@pytest.mark.parametrize(("use", "subject"), SUBJECTS)
def test_unfenced_with_no_binding_recorded_still_asks_nothing(no_provider, unfenced, use, subject):
    result = role_runtime.ask(use, subject, SAVED, SETTINGS)
    assert result["reason"] == "ROLE_BINDING_NOT_RECORDED" and result["held"] is False
    assert result["generated"] is None and result["provider_request_performed"] is False


def test_unfenced_bound_call_goes_out_once_with_the_roles_model(unfenced, monkeypatch):
    monkeypatch.setattr(model_bindings, "BOUND", (BOUND,))
    calls = []

    def generate(settings, prompt, **options):
        calls.append((settings, prompt, options))
        return "Green means the process was seen."

    monkeypatch.setattr(ai_provider, "generate", generate)
    result = role_runtime.ask("label", "green", SAVED, SETTINGS)
    assert result["generated"] == "Green means the process was seen."
    assert result["generated_label"] == role_uses.GENERATED_LABEL and result["reason"] is None
    assert result["provider_request_performed"] is True and result["model"] == "qwen2.5:7b"
    (settings, prompt, options), = calls
    assert (settings.model, settings.model_digest, settings.keep_warm) == ("qwen2.5:7b", "a" * 64, False)
    assert settings.endpoint == SETTINGS.endpoint and settings.provider == "ollama"
    assert prompt == role_uses.packet("label", "green").prompt
    assert options == {"max_tokens": role_runtime.MAX_TOKENS}
    assert role_runtime.MAX_TOKENS <= 256


@pytest.mark.parametrize(("settings", "saved", "reason"), [
    (AISettings(enabled=False), SAVED, "DISABLED"),
    (AISettings(enabled=True, provider="llama-cpp", endpoint="http://127.0.0.1:8080"), SAVED,
     "BINDING_ADAPTER_MISMATCH"),
    (SETTINGS, {"explain": {"model": "qwen2.5:14b", "model_digest": "a" * 64}}, "BINDING_MODEL_MISMATCH"),
    (SETTINGS, {"explain": {"model": "qwen2.5:7b", "model_digest": "c" * 64}}, "BINDING_DIGEST_MISMATCH"),
    (SETTINGS, {}, "ROLE_NOT_SAVED"),
])
def test_unfenced_refusals_come_before_any_provider_request(no_provider, unfenced, monkeypatch, settings, saved,
                                                             reason):
    monkeypatch.setattr(model_bindings, "BOUND", (BOUND,))
    result = role_runtime.ask("label", "green", saved, settings)
    assert result["reason"] == reason and result["provider_request_performed"] is False
    assert result["generated"] is None and result["written"]


def test_unfenced_search_role_is_not_covered_by_an_explain_binding(no_provider, unfenced, monkeypatch):
    monkeypatch.setattr(model_bindings, "BOUND", (BOUND,))
    assert role_runtime.ask("manual", "model files", SAVED, SETTINGS)["reason"] == "ROLE_BINDING_NOT_RECORDED"


def test_unfenced_provider_error_is_a_fixed_reason(unfenced, monkeypatch):
    monkeypatch.setattr(model_bindings, "BOUND", (BOUND,))

    def generate(settings, prompt, **options):
        raise ai_provider.AIProviderError("MODEL_MISMATCH")

    monkeypatch.setattr(ai_provider, "generate", generate)
    result = role_runtime.ask("label", "green", SAVED, SETTINGS)
    assert result["reason"] == "GENERATION_FAILED" and result["generated"] is None
    json.dumps(result)


def test_admit_runs_before_generate_and_its_reason_stops_the_call():
    order = []

    def admit(role, choice):
        order.append(("admit", role, choice))
        return "STOPPED"

    import megalodon.local_model_runtime as fence
    original = fence.binding_failure
    fence.binding_failure = lambda: None
    try:
        result = role_uses.answer("label", "green", SAVED, admit=admit,
                                  generate=lambda c, p: pytest.fail("generate ran"))
    finally:
        fence.binding_failure = original
    assert order == [("admit", "explain", CHOICE)]
    assert result["reason"] == "STOPPED" and result["provider_request_performed"] is False


def test_no_part_of_the_product_calls_the_role_runtime_yet():
    for path in (ROOT / "megalodon").rglob("*.py"):
        if path.name != "role_runtime.py":
            assert "role_runtime" not in path.read_text(encoding="utf-8"), path.name
