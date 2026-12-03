"""Multi-provider model router.

Local Ollama, OpenAI-compatible endpoints (OpenAI, Groq, OpenRouter, DeepSeek,
Mistral, Together, vLLM, LM Studio), Anthropic, Gemini and Azure OpenAI all
speak through one interface. If nothing is reachable the deterministic rules
engine keeps working; every incident records which provider answered.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from typing import Any

import httpx

from ..config import (
    LLM_BACKEND, LLM_CHAIN, LLM_MAX_TOKENS, LLM_TEMPERATURE, LLM_TIMEOUT,
    OLLAMA_MODEL, OLLAMA_URL, OPENAI_API_KEY, OPENAI_BASE_URL, OPENAI_MODEL,
    PROVIDERS, provider_configured, provider_key,
)


@dataclass
class LLMResult:
    text: str
    model: str


_CACHE: dict[str, Any] = {"ollama": (0.0, False), "models": (0.0, []), "health": (0.0, None)}


def ollama_available(timeout: float = 1.2, *, force: bool = False) -> bool:
    now = time.time()
    checked, value = _CACHE["ollama"]
    if not force and now - checked < 10:
        return bool(value)
    try:
        resp = httpx.get(f"{OLLAMA_URL}/api/tags", timeout=timeout)
        value = resp.status_code == 200
    except Exception:
        value = False
    _CACHE["ollama"] = (now, value)
    return bool(value)


def ollama_models(*, force: bool = False) -> list[str]:
    now = time.time()
    checked, value = _CACHE["models"]
    if not force and now - checked < 10:
        return list(value)
    try:
        resp = httpx.get(f"{OLLAMA_URL}/api/tags", timeout=2.0)
        value = [m.get("name", "") for m in resp.json().get("models", []) if m.get("name")]
    except Exception:
        value = []
    _CACHE["models"] = (now, value)
    return list(value)


def available(name: str) -> bool:
    if name == "deterministic":
        return True
    if name == "ollama":
        return ollama_available()
    return provider_configured(name)


def chain() -> list[str]:
    return [part.strip() for part in LLM_CHAIN.split(",") if part.strip()]


def active_provider_name() -> str:
    """Resolution order: UI selection -> env override -> first available in chain."""
    try:
        from ..db import get_setting

        selected = get_setting("llm.provider", "")
        if selected and selected != "auto":
            return selected
    except Exception:
        pass
    if LLM_BACKEND not in {"", "auto"}:
        return LLM_BACKEND
    for name in chain():
        if name in PROVIDERS and available(name):
            return name
    return "deterministic"


def _model(name: str) -> str:
    return str(PROVIDERS.get(name, {}).get("model") or "deterministic-rules")


class LLM:
    """One interface, any provider. ``generate`` raises when no model answers."""

    def __init__(self, backend: str | None = None) -> None:
        requested = (backend or "auto").lower()
        if requested in {"", "auto"}:
            self.backend = active_provider_name()
        else:
            self.backend = requested
        if self.backend not in PROVIDERS and self.backend != "deterministic":
            self.backend = "deterministic"

    @property
    def provider(self) -> dict[str, Any]:
        return PROVIDERS.get(self.backend, {})

    @property
    def model_name(self) -> str:
        if self.backend == "ollama":
            return OLLAMA_MODEL
        if self.backend == "openai":
            return OPENAI_MODEL
        return _model(self.backend) if self.backend != "deterministic" else "deterministic-rules"

    @property
    def label(self) -> str:
        if self.backend == "deterministic":
            return "Deterministic rules"
        return str(self.provider.get("label") or self.backend)

    def generate(self, system: str, prompt: str) -> LLMResult:
        kind = self.provider.get("kind")
        if self.backend == "deterministic":
            raise RuntimeError("deterministic backend has no generative model")
        if kind == "ollama":
            return self._ollama(system, prompt)
        if kind == "anthropic":
            return self._anthropic(system, prompt)
        if kind == "gemini":
            return self._gemini(system, prompt)
        if kind == "azure":
            return self._azure(system, prompt)
        if kind == "openai":
            return self._openai(system, prompt)
        raise RuntimeError(f"provider '{self.backend}' has no adapter")

    # -- adapters ----------------------------------------------------------
    def _ollama(self, system: str, prompt: str) -> LLMResult:
        payload = {
            "model": OLLAMA_MODEL,
            "system": system,
            "prompt": prompt,
            "stream": False,
            "options": {"temperature": LLM_TEMPERATURE, "num_predict": LLM_MAX_TOKENS},
        }
        resp = httpx.post(f"{OLLAMA_URL}/api/generate", json=payload, timeout=LLM_TIMEOUT)
        resp.raise_for_status()
        return LLMResult(text=resp.json().get("response", "").strip(), model=OLLAMA_MODEL)

    def _openai(self, system: str, prompt: str) -> LLMResult:
        spec = self.provider
        key = provider_key(self.backend) or OPENAI_API_KEY
        headers = {"Authorization": f"Bearer {key}"}
        if self.backend == "openrouter":
            headers.update({"HTTP-Referer": "https://github.com/sightline", "X-Title": "Sightline"})
        payload = {
            "model": self.model_name,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": prompt},
            ],
            "temperature": LLM_TEMPERATURE,
            "max_tokens": LLM_MAX_TOKENS,
        }
        resp = httpx.post(
            f"{str(spec.get('base') or OPENAI_BASE_URL).rstrip('/')}/chat/completions",
            json=payload, headers=headers, timeout=LLM_TIMEOUT,
        )
        resp.raise_for_status()
        text = resp.json()["choices"][0]["message"]["content"]
        return LLMResult(text=str(text).strip(), model=self.model_name)

    def _azure(self, system: str, prompt: str) -> LLMResult:
        spec = self.provider
        base = str(spec.get("base") or "").rstrip("/")
        version = os.environ.get("SIGHTLINE_AZURE_API_VERSION") or os.environ.get(
            "AZURE_OPENAI_API_VERSION", "2024-08-01-preview"
        )
        payload = {
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": prompt},
            ],
            "temperature": LLM_TEMPERATURE,
            "max_tokens": LLM_MAX_TOKENS,
        }
        resp = httpx.post(
            f"{base}/openai/deployments/{self.model_name}/chat/completions?api-version={version}",
            json=payload,
            headers={"api-key": provider_key("azure")},
            timeout=LLM_TIMEOUT,
        )
        resp.raise_for_status()
        text = resp.json()["choices"][0]["message"]["content"]
        return LLMResult(text=str(text).strip(), model=self.model_name)

    def _anthropic(self, system: str, prompt: str) -> LLMResult:
        spec = self.provider
        resp = httpx.post(
            f"{str(spec.get('base')).rstrip('/')}/messages",
            headers={
                "x-api-key": provider_key("anthropic"),
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            json={
                "model": self.model_name,
                "max_tokens": LLM_MAX_TOKENS,
                "temperature": LLM_TEMPERATURE,
                "system": system,
                "messages": [{"role": "user", "content": prompt}],
            },
            timeout=LLM_TIMEOUT,
        )
        resp.raise_for_status()
        blocks = resp.json().get("content", [])
        text = "".join(block.get("text", "") for block in blocks if block.get("type") == "text")
        return LLMResult(text=text.strip(), model=self.model_name)

    def _gemini(self, system: str, prompt: str) -> LLMResult:
        spec = self.provider
        key = provider_key("gemini")
        resp = httpx.post(
            f"{str(spec.get('base')).rstrip('/')}/models/{self.model_name}:generateContent?key={key}",
            json={
                "system_instruction": {"parts": [{"text": system}]},
                "contents": [{"role": "user", "parts": [{"text": prompt}]}],
                "generationConfig": {
                    "temperature": LLM_TEMPERATURE,
                    "maxOutputTokens": LLM_MAX_TOKENS,
                },
            },
            timeout=LLM_TIMEOUT,
        )
        resp.raise_for_status()
        candidates = resp.json().get("candidates", [])
        text = ""
        if candidates:
            text = "".join(p.get("text", "") for p in candidates[0].get("content", {}).get("parts", []))
        return LLMResult(text=text.strip(), model=self.model_name)

    # -- introspection -----------------------------------------------------
    def health(self) -> dict[str, Any]:
        chain_status = []
        for name in chain():
            if name not in PROVIDERS:
                continue
            chain_status.append(
                {
                    "name": name,
                    "label": PROVIDERS[name]["label"],
                    "configured": provider_configured(name),
                    "reachable": ollama_available() if name == "ollama" else provider_configured(name),
                }
            )
        return {
            "backend": self.backend,
            "provider": self.label,
            "model": self.model_name,
            "available": self.backend != "deterministic",
            "local": bool(self.provider.get("local")),
            "ollama_url": OLLAMA_URL,
            "models": ollama_models() if self.backend == "ollama" else [],
            "chain": chain_status,
            "note": "Deterministic rules only — connect a model for narrative triage." if self.backend == "deterministic" else "",
        }


def provider_health(*, force: bool = False) -> dict[str, Any]:
    now = time.time()
    checked, value = _CACHE["health"]
    if not force and value is not None and now - checked < 15:
        return value
    data = LLM().health()
    data["providers"] = []
    for name in PROVIDERS:
        if name == "ollama":
            reachable = ollama_available(force=force)
            models = ollama_models(force=force) if reachable else []
            data["providers"].append(
                {"name": name, "label": PROVIDERS[name]["label"], "configured": True,
                 "reachable": reachable, "local": True, "model": OLLAMA_MODEL, "models": models}
            )
        else:
            data["providers"].append(
                {"name": name, "label": PROVIDERS[name]["label"],
                 "configured": provider_configured(name), "reachable": provider_configured(name),
                 "local": False, "model": PROVIDERS[name]["model"], "models": []}
            )
    _CACHE["health"] = (now, data)
    return data


def clear_cache() -> None:
    _CACHE["health"] = (0.0, None)
    _CACHE["ollama"] = (0.0, False)
    _CACHE["models"] = (0.0, [])


def test_provider(name: str) -> dict[str, Any]:
    if name not in PROVIDERS:
        raise ValueError(f"unknown provider '{name}'")
    if name != "ollama" and not provider_configured(name):
        raise ValueError(f"{PROVIDERS[name]['label']} is not configured — add its API key first")
    if name == "ollama" and not ollama_available(force=True):
        raise ValueError("Ollama is not reachable — run 'ollama serve' and pull a model")
    started = time.perf_counter()
    result = LLM(name).generate("You are a connectivity check.", "Reply with exactly: READY")
    elapsed = round((time.perf_counter() - started) * 1000)
    return {"provider": name, "model": result.model, "latency_ms": elapsed, "reply": result.text[:200]}


def extract_json(text: str) -> dict[str, Any]:
    """Pull the first JSON object out of a model response."""
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end <= start:
        raise ValueError("no JSON object in model response")
    return json.loads(text[start : end + 1])
