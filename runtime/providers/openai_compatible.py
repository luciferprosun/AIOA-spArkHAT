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

    def generate(self, prompt: str) -> str:
        body = {
            "model": self.model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0,
            "max_tokens": int(os.getenv("OPENAI_COMPATIBLE_MAX_TOKENS", "1200")),
        }
        request = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=json.dumps(body).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=90) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as error:
            detail = error.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"{self.provider} HTTP {error.code}: {detail}") from error

        return payload["choices"][0]["message"]["content"].strip()

    def generate_exact(self, request, cancel, deadline, *, fixture=False):
        """One bounded request with explicit response identity, no fallback."""
        from .exact import generate_http_exact

        return generate_http_exact(self, request, cancel, deadline, fixture=fixture)
