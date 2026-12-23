"""The call a role use would make. Nothing in this release calls it.

`ask` joins three checks before any request: the release fence (inside
`role_uses.answer`), the role's accepted binding, and then the existing
Ollama path, which itself rechecks the fence, the listener and the model's
digest. With no binding recorded the second check always refuses.
"""
from __future__ import annotations

from dataclasses import replace

from . import ai_provider, model_bindings, role_uses

# Enough for a reply of role_uses.MAX_GENERATED characters; the provider's own ceiling is 256.
MAX_TOKENS = 160


def ask(use, subject, roles, settings) -> dict:
    """Answer one use, adding a model's labelled note only for a role whose binding admits this exact call."""
    def admit(role, choice):
        if settings.enabled is not True:
            return "DISABLED"
        return model_bindings.admit(
            role, adapter=settings.provider, model=choice["model"], model_digest=choice["model_digest"],
            prompt_version=role_uses.PROMPT_VERSION, use_schema=role_uses.SCHEMA)

    observation = ai_provider.GenerationObservation()

    def generate(choice, prompt):
        chosen = replace(settings, model=choice["model"], model_digest=choice["model_digest"], keep_warm=False)
        return ai_provider.generate(chosen, prompt, max_tokens=MAX_TOKENS, observation=observation)

    result = role_uses.answer(use, subject, roles, generate=generate, admit=admit)
    receipt = result["activity_receipt"]
    if receipt["generation_attempted"]:
        receipt.update(request_sent=observation.request_sent,
                       communication_confirmed=observation.communication_confirmed,
                       response_received=observation.response_received)
        result["provider_request_performed"] = observation.request_sent
    return result
