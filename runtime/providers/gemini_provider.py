from __future__ import annotations

import os

from .base import ModelProvider


class GeminiProvider(ModelProvider):
    """Gemini implementation of the small provider interface."""

    def __init__(self, api_key: str, model: str) -> None:
        try:
            from google import genai
        except ImportError as error:
            raise ImportError(
                "google-genai is required only when the Gemini provider is selected."
            ) from error

        os.environ["GEMINI_API_KEY"] = api_key
        os.environ.pop("GOOGLE_API_KEY", None)
        super().__init__(provider="gemini", model=model)
        self.client = genai.Client(api_key=api_key)

    @staticmethod
    def native_tool_payload(canonical, continuation, specs):
        system, prompt = (m['content'] for m in canonical['messages'])
        payload = {'systemInstruction': {'parts': [{'text': system}]},
                   'contents': [{'role': 'user', 'parts': [{'text': prompt}]}, *continuation],
                   'generationConfig': {'maxOutputTokens': canonical['max_tokens']}}
        if specs:
            payload['tools'] = [{'functionDeclarations': [
                dict(name=s['name'], description=s['description'], parametersJsonSchema=s['parameters'])
                for s in specs]}]
            payload['toolConfig'] = {'functionCallingConfig': {'mode': 'AUTO'}}
        return payload

    def generate(self, prompt: str) -> str:
        from .exact import ExactCallError
        from runtime.mission.agent_identity import InvocationRole
        from runtime.mission.model_entrypoint import ModelEntrypoint

        payload = {'model': self.model, 'messages': [{'role': 'user', 'content': prompt}], 'max_tokens': 2048}
        prepared = ModelEntrypoint.prepare_json(
            payload, provider=self.provider, role=InvocationRole.MANAGED_ADVISOR,
            transport_scope='LIVE', output_limit=2048, input_limit=65536, response_limit=262144,
            timeout=30,
        )
        prepared.validate(prepared.canonical_body)
        messages = prepared.payload()['messages']
        response = self.client.models.generate_content(
            model=self.model,
            contents=messages[1]['content'],
            config={'system_instruction': messages[0]['content'], 'max_output_tokens': 2048},
        )
        text = (response.text or "").strip()
        if len(text.encode()) > 262144:
            raise ExactCallError('HTTP_BODY_LIMIT_EXCEEDED')
        return text
