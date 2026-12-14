from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from .base import ModelProvider


LLAMA_MODEL = 'meta-llama/llama-3.3-70b-instruct'
LLAMA_SELECTOR = 'openai-compat/' + LLAMA_MODEL


class OpenAICompatibleProvider(ModelProvider):
    """Minimal OpenAI-compatible chat completions provider.

    This keeps provider switching independent from the agent runtime without
    adding another package dependency.
    """

    def __init__(
        self,
        provider: str,
        api_key: str,
        model: str,
        base_url: str,
    ) -> None:
        super().__init__(provider=provider, model=model)
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")

    @classmethod
    def from_environment(cls, model):
        api_key = os.getenv('OPENAI_COMPATIBLE_API_KEY', '').strip()
        base_url = os.getenv('OPENAI_COMPATIBLE_BASE_URL', '').strip()
        if not api_key:
            raise FileNotFoundError('OPENAI_COMPATIBLE_API_KEY not found')
        if not base_url:
            raise FileNotFoundError('OPENAI_COMPATIBLE_BASE_URL not found')
        return cls('openai-compat', api_key, model, base_url)

    @classmethod
    def modular_connection(cls):
        """Read the owner-configured direct-chat route without contacting it."""
        try:
            adapter = cls.from_environment(LLAMA_MODEL)
            url = urlsplit(adapter.base_url)
            if (url.scheme == 'https' and url.hostname and url.username is None
                    and url.password is None and not url.query and not url.fragment
                    and (url.port is None or url.port == 443)
                    and all(32 < ord(char) < 127 for char in adapter.base_url)
                    and all(32 < ord(char) < 127 for char in adapter.api_key)):
                return adapter
        except (FileNotFoundError, ValueError):
            pass
        return None

    @staticmethod
    def native_tool_payload(canonical, continuation):
        return {**canonical, 'messages': [*canonical['messages'], *continuation]}

    def generate(self, prompt: str) -> str:
        from runtime.mission.agent_identity import InvocationRole
        from runtime.mission.model_entrypoint import ModelEntrypoint

        max_tokens = int(os.getenv("OPENAI_COMPATIBLE_MAX_TOKENS", "1200"))
        body = {
            "model": self.model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0,
            "max_tokens": max_tokens,
        }
        prepared = ModelEntrypoint.prepare_json(
            body, provider=self.provider, role=InvocationRole.MANAGED_ADVISOR,
            transport_scope='LIVE', output_limit=min(max_tokens, 4096), input_limit=65536,
            response_limit=262144, timeout=90,
        )
        prepared.validate(prepared.canonical_body)
        request = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=prepared.canonical_body,
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=90) as response:
                raw = response.read(262145)
                if len(raw) > 262144:
                    raise RuntimeError('HTTP_BODY_LIMIT_EXCEEDED')
                payload = json.loads(raw.decode("utf-8"))
        except urllib.error.HTTPError as error:
            raise RuntimeError(f"{self.provider} HTTP {error.code}") from None

        return payload["choices"][0]["message"]["content"].strip()

    def generate_exact(self, request, cancel, deadline, *, fixture=False):
        """One bounded request with explicit response identity, no fallback."""
        from .exact import generate_http_exact

        return generate_http_exact(self, request, cancel, deadline, fixture=fixture)
