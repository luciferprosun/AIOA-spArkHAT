from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

from .base import ModelProvider
from .openai_compatible import OpenAICompatibleProvider


class GemmaProvider(ModelProvider):
    """Gemma worker provider with local Ollama first and HF fallback."""

    def __init__(self, model: str = "gemma3:4b") -> None:
        super().__init__(provider="gemma", model=model)
        self.ollama_url = os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434").rstrip("/")
        self.hf_token = os.getenv("HF_TOKEN", "").strip() or os.getenv("HUGGINGFACE_API_KEY", "").strip()
        self.hf_model = os.getenv("GEMMA_HF_MODEL", "google/gemma-2-2b-it")
        self.openai_base_url = os.getenv("GEMMA_OPENAI_BASE_URL", "").strip().rstrip("/")
        self.openai_api_key = os.getenv("GEMMA_OPENAI_API_KEY", "").strip()

    def generate(self, prompt: str) -> str:
        errors: list[str] = []

        try:
            return self._generate_ollama(prompt)
        except Exception as error:
            errors.append(f"ollama: {error}")

        if self.hf_token:
            try:
                return self._generate_huggingface(prompt)
            except Exception as error:
                errors.append(f"huggingface: {error}")

        if self.openai_base_url:
            try:
                provider = OpenAICompatibleProvider(
                    provider="gemma",
                    api_key=self.openai_api_key,
                    model=self.model,
                    base_url=self.openai_base_url,
                )
                return provider.generate(prompt)
            except Exception as error:
                errors.append(f"openai-compatible: {error}")

        raise RuntimeError(
            "Gemma worker provider is not configured or reachable. Checked:\n- "
            + "\n- ".join(errors)
        )

    def _generate_ollama(self, prompt: str) -> str:
        from runtime.mission.agent_identity import InvocationRole
        from runtime.mission.model_entrypoint import ModelEntrypoint

        payload = {'model': self.model, 'messages': [{'role': 'user', 'content': prompt}], 'max_tokens': 700}
        prepared = ModelEntrypoint.prepare_json(
            payload, provider='gemma', role=InvocationRole.MANAGED_ADVISOR,
            transport_scope='LIVE', output_limit=700, input_limit=65536, response_limit=262144,
            timeout=45,
        )
        prepared.validate(prepared.canonical_body)
        messages = prepared.payload()['messages']
        body = {
            "model": self.model,
            "system": messages[0]['content'],
            "prompt": messages[1]['content'],
            "options": {"num_predict": 700},
            "stream": False,
        }
        request = urllib.request.Request(
            f"{self.ollama_url}/api/generate",
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=45) as response:
            payload = json.loads(response.read().decode("utf-8"))
        return str(payload.get("response", "")).strip()

    def _generate_huggingface(self, prompt: str) -> str:
        from .exact import ExactCallError

        raise ExactCallError('MODEL_AGENT_CONTEXT_UNSUPPORTED')
