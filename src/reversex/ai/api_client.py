"""
ReverseX AI API Integration Client
Connects ReverseX to real cloud/local generative AI APIs:
OpenRouter API (Llama 3.3 70B / Gemini), Google Gemini API, OpenAI API, and Custom LLM Endpoints.
"""

import json
import os
import urllib.request
import urllib.error
from typing import Dict, Any, Optional, Tuple


DEFAULT_OPENROUTER_KEY = os.environ.get("OPENROUTER_API_KEY", "")
DEFAULT_GEMINI_KEY = os.environ.get("GEMINI_API_KEY", "")


class AIAPIClient:
    def __init__(
        self,
        provider: str = "OPENROUTER",  # "OPENROUTER" | "GEMINI" | "OPENAI" | "OFFLINE"
        api_key: Optional[str] = None,
        model_name: Optional[str] = None,
        custom_endpoint: Optional[str] = None,
    ):
        self.provider = provider.upper()
        if api_key:
            self.api_key = api_key
        elif self.provider == "OPENROUTER":
            self.api_key = DEFAULT_OPENROUTER_KEY
        elif self.provider == "GEMINI":
            self.api_key = DEFAULT_GEMINI_KEY
        else:
            self.api_key = ""

        if model_name:
            self.model_name = model_name
        elif self.provider == "OPENROUTER":
            self.model_name = "meta-llama/llama-3.3-70b-instruct"
        elif self.provider == "GEMINI":
            self.model_name = "gemini-1.5-flash"
        else:
            self.model_name = "gpt-4o-mini"

        self.custom_endpoint = custom_endpoint or "http://localhost:11434/api/generate"

    def is_configured(self) -> bool:
        if self.provider == "OFFLINE":
            return True
        return bool(self.api_key and len(self.api_key.strip()) > 5)

    def query_llm(self, prompt: str, system_instructions: str = "") -> Tuple[bool, str]:
        """Sends prompt to the configured AI API. Returns: (success: bool, response_or_error: str)"""
        if self.provider == "OPENROUTER":
            return self._call_openrouter(prompt, system_instructions)
        elif self.provider == "GEMINI":
            return self._call_gemini(prompt, system_instructions)
        elif self.provider == "OPENAI":
            return self._call_openai(prompt, system_instructions)
        elif self.provider == "CUSTOM":
            return self._call_custom(prompt, system_instructions)
        else:
            return (False, "Offline Mode active: No remote API invoked.")

    def _call_openrouter(self, prompt: str, system_instructions: str) -> Tuple[bool, str]:
        if not self.api_key:
            return (False, "OpenRouter API key not provided.")

        url = "https://openrouter.ai/api/v1/chat/completions"
        model = self.model_name or "meta-llama/llama-3.3-70b-instruct"

        messages = []
        if system_instructions:
            messages.append({"role": "system", "content": system_instructions})
        messages.append({"role": "user", "content": prompt})

        payload = {
            "model": model,
            "messages": messages,
            "temperature": 0.2,
            "max_tokens": 2048,
        }

        try:
            req_data = json.dumps(payload).encode("utf-8")
            req = urllib.request.Request(
                url,
                data=req_data,
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {self.api_key}",
                    "HTTP-Referer": "https://github.com/rafaysadiq-cys/ReverseX",
                    "X-Title": "ReverseX Universal Reverse Engineering Workstation",
                },
                method="POST"
            )
            with urllib.request.urlopen(req, timeout=12) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                text = data["choices"][0]["message"]["content"]
                return (True, text)
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="ignore")
            return (False, f"OpenRouter API Error (HTTP {e.code}): {err_body}")
        except Exception as e:
            return (False, f"Network connection failed: {str(e)}")

    def _call_gemini(self, prompt: str, system_instructions: str) -> Tuple[bool, str]:
        if not self.api_key:
            return (False, "Google Gemini API key not provided.")

        model = self.model_name or "gemini-1.5-flash"
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={self.api_key}"

        combined_text = f"{system_instructions}\n\n{prompt}" if system_instructions else prompt
        payload = {
            "contents": [{"parts": [{"text": combined_text}]}],
            "generationConfig": {"temperature": 0.2, "maxOutputTokens": 2048}
        }

        try:
            req_data = json.dumps(payload).encode("utf-8")
            req = urllib.request.Request(
                url,
                data=req_data,
                headers={"Content-Type": "application/json"},
                method="POST"
            )
            with urllib.request.urlopen(req, timeout=12) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                text = data["candidates"][0]["content"]["parts"][0]["text"]
                return (True, text)
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="ignore")
            return (False, f"Gemini API Error (HTTP {e.code}): {err_body}")
        except Exception as e:
            return (False, f"Network connection failed: {str(e)}")

    def _call_openai(self, prompt: str, system_instructions: str) -> Tuple[bool, str]:
        if not self.api_key:
            return (False, "OpenAI API key not provided.")

        model = self.model_name or "gpt-4o-mini"
        url = "https://api.openai.com/v1/chat/completions"

        messages = []
        if system_instructions:
            messages.append({"role": "system", "content": system_instructions})
        messages.append({"role": "user", "content": prompt})

        payload = {"model": model, "messages": messages, "temperature": 0.2, "max_tokens": 2048}

        try:
            req_data = json.dumps(payload).encode("utf-8")
            req = urllib.request.Request(
                url,
                data=req_data,
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {self.api_key}",
                },
                method="POST"
            )
            with urllib.request.urlopen(req, timeout=12) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                text = data["choices"][0]["message"]["content"]
                return (True, text)
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="ignore")
            return (False, f"OpenAI API Error (HTTP {e.code}): {err_body}")
        except Exception as e:
            return (False, f"Network connection failed: {str(e)}")

    def _call_custom(self, prompt: str, system_instructions: str) -> Tuple[bool, str]:
        payload = {"prompt": f"{system_instructions}\n\n{prompt}", "stream": False}
        try:
            req_data = json.dumps(payload).encode("utf-8")
            req = urllib.request.Request(
                self.custom_endpoint,
                data=req_data,
                headers={"Content-Type": "application/json"},
                method="POST"
            )
            with urllib.request.urlopen(req, timeout=12) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                text = data.get("response", data.get("text", str(data)))
                return (True, text)
        except Exception as e:
            return (False, f"Custom API Error: {str(e)}")
