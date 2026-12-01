"""LLM backend abstraction: local Ollama, or a deterministic fallback.

The fallback exists so the pipeline, tests and demo never dead-end when no model
is running. Every incident records which backend produced it, so an evaluation
can never mistake heuristic output for model output.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

import httpx

from ..config import LLM_BACKEND, LLM_TEMPERATURE, LLM_TIMEOUT, OLLAMA_MODEL, OLLAMA_URL


@dataclass
class LLMResult:
    text: str
    model: str


def ollama_available(timeout: float = 1.5) -> bool:
    try:
        resp = httpx.get(f"{OLLAMA_URL}/api/tags", timeout=timeout)
        return resp.status_code == 200
    except Exception:
        return False


def ollama_models() -> list[str]:
    try:
        resp = httpx.get(f"{OLLAMA_URL}/api/tags", timeout=2.0)
        return [m.get("name", "") for m in resp.json().get("models", [])]
    except Exception:
        return []


class LLM:
    """Small wrapper so callers never care which backend answered."""

    def __init__(self, backend: str | None = None) -> None:
        requested = (backend or LLM_BACKEND).lower()
        if requested == "auto":
            self.backend = "ollama" if ollama_available() else "deterministic"
        else:
            self.backend = requested

    @property
    def model_name(self) -> str:
        return OLLAMA_MODEL if self.backend == "ollama" else "deterministic-rules"

    def generate(self, system: str, prompt: str) -> LLMResult:
        if self.backend != "ollama":
            raise RuntimeError("deterministic backend has no generative model")

        payload: dict[str, Any] = {
            "model": OLLAMA_MODEL,
            "system": system,
            "prompt": prompt,
            "stream": False,
            "options": {"temperature": LLM_TEMPERATURE},
        }
        resp = httpx.post(f"{OLLAMA_URL}/api/generate", json=payload, timeout=LLM_TIMEOUT)
        resp.raise_for_status()
        return LLMResult(text=resp.json().get("response", "").strip(), model=OLLAMA_MODEL)

    def health(self) -> dict[str, Any]:
        return {
            "backend": self.backend,
            "model": self.model_name,
            "ollama_url": OLLAMA_URL,
            "models": ollama_models() if self.backend == "ollama" else [],
        }


def extract_json(text: str) -> dict[str, Any]:
    """Pull the first JSON object out of a model response."""
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end <= start:
        raise ValueError("no JSON object in model response")
    return json.loads(text[start : end + 1])
