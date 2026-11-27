import pytest
from reversex.ai.api_client import AIAPIClient


def test_ai_api_client_offline_fallback():
    client = AIAPIClient(provider="OFFLINE")
    assert client.is_configured() is True
    success, msg = client.query_llm("test prompt")
    assert success is False
    assert "Offline Mode" in msg


def test_ai_api_client_openrouter_config():
    client = AIAPIClient(provider="OPENROUTER", api_key="test-openrouter-key-123456")
    assert client.is_configured() is True
    assert "llama-3.3-70b" in client.model_name


def test_ai_api_client_gemini_config():
    client = AIAPIClient(provider="GEMINI", api_key="dummy_key_123456789")
    assert client.is_configured() is True
    assert client.model_name == "gemini-1.5-flash"


def test_ai_api_client_openai_config():
    client = AIAPIClient(provider="OPENAI", api_key="sk-test-key-123456789")
    assert client.is_configured() is True
    assert client.model_name == "gpt-4o-mini"
