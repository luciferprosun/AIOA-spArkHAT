"""HANDOFF-23: pluggable-model layer tests (Llama presets + openai-compat).

No network, no keys on disk: the openai-compat provider reads its key and
base URL from the environment only, and the tests set them with patch.dict.
"""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from runtime.providers.config import ProviderManager
from runtime.providers.openai_compatible import OpenAICompatibleProvider


class ModelPluginTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        with patch("runtime.providers.config.load_api_environment"):
            self.manager = ProviderManager(Path(self.temp.name), state_dir=Path(self.temp.name))

    def test_llama_preset_resolves_to_openrouter(self):
        self.assertEqual(
            self.manager.normalize_model_name("llama"),
            "openrouter/meta-llama/llama-3.3-70b-instruct")
        self.assertEqual(
            self.manager.normalize_model_name("llama-openrouter"),
            "openrouter/meta-llama/llama-3.3-70b-instruct")

    def test_llama_compat_preset_resolves_to_generic_endpoint(self):
        self.assertEqual(
            self.manager.normalize_model_name("llama-compat"),
            "openai-compat/meta-llama/llama-3.3-70b-instruct")

    def test_openai_compat_builds_from_environment(self):
        env = {"OPENAI_COMPATIBLE_API_KEY": "test-key-not-a-real-credential",
               "OPENAI_COMPATIBLE_BASE_URL": "https://llama.example.invalid/v1"}
        with patch.dict(os.environ, env):
            provider = self.manager._build_provider(
                "openai-compat/meta-llama/llama-3.3-70b-instruct")
        self.assertIs(type(provider), OpenAICompatibleProvider)
        self.assertEqual(provider.provider, "openai-compat")
        self.assertEqual(provider.model, "meta-llama/llama-3.3-70b-instruct")
        self.assertEqual(provider.base_url, "https://llama.example.invalid/v1")
        self.assertEqual(provider.api_key, "test-key-not-a-real-credential")

    def test_openai_compat_requires_key_and_base_url(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(FileNotFoundError):
                self.manager._build_provider("openai-compat/some-model")
        with patch.dict(os.environ,
                        {"OPENAI_COMPATIBLE_API_KEY": "x"}, clear=True):
            with self.assertRaises(FileNotFoundError):
                self.manager._build_provider("openai-compat/some-model")

    def test_openai_compat_availability_follows_environment(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(
                self.manager._provider_is_available("openai-compat"))
        env = {"OPENAI_COMPATIBLE_API_KEY": "x",
               "OPENAI_COMPATIBLE_BASE_URL": "https://example.invalid/v1"}
        with patch.dict(os.environ, env):
            self.assertTrue(
                self.manager._provider_is_available("openai-compat"))

    def test_unified_chat_requires_an_exact_https_connection(self):
        for url in ("http://example.invalid/v1", "https://someone@example.invalid/v1",
                    "https://example.invalid/v1?query=1"):
            with self.subTest(url=url), patch.dict(os.environ, {
                "OPENAI_COMPATIBLE_API_KEY": "synthetic-fixture-key",
                "OPENAI_COMPATIBLE_BASE_URL": url,
            }, clear=True):
                self.assertIsNone(OpenAICompatibleProvider.modular_connection())

    def test_openai_compat_is_not_a_removed_provider(self):
        env = {"OPENAI_COMPATIBLE_API_KEY": "x",
               "OPENAI_COMPATIBLE_BASE_URL": "https://example.invalid/v1"}
        with patch.dict(os.environ, env):
            provider = self.manager._build_provider("openai-compat/m")
        self.assertEqual(provider.provider, "openai-compat")


if __name__ == "__main__":
    unittest.main()
