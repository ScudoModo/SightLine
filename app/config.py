"""Central configuration. Every path is derived from the repo root."""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

DATA_DIR = Path(os.environ.get("SOC_DATA", BASE_DIR / "data"))
FIXTURE_DIR = DATA_DIR / "fixtures"
REPORTS_DIR = Path(os.environ.get("SOC_REPORTS", BASE_DIR / "reports"))
EVIDENCE_DIR = Path(os.environ.get("SOC_EVIDENCE", BASE_DIR / "evidence"))
RULES_PATH = BASE_DIR / "app" / "detect" / "rules.yaml"
ANSWER_KEY_PATH = BASE_DIR / "app" / "detect" / "answer_key.yaml"
DB_PATH = Path(os.environ.get("SOC_DB", DATA_DIR / "soc.db"))

# LLM
LLM_BACKEND = os.environ.get("SOC_LLM", "auto")  # auto | ollama | deterministic
OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")
OLLAMA_MODEL = os.environ.get("SOC_MODEL", "qwen2.5:3b")
LLM_TIMEOUT = float(os.environ.get("SOC_LLM_TIMEOUT", "120"))
LLM_TEMPERATURE = float(os.environ.get("SOC_TEMPERATURE", "0.2"))

# Any OpenAI-compatible endpoint (LM Studio, vLLM, Groq, OpenAI, ...)
OPENAI_BASE_URL = os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1")
OPENAI_API_KEY = os.environ.get("OPENAI_API_KEY", "")
OPENAI_MODEL = os.environ.get("OPENAI_MODEL", "gpt-4o-mini")

# Correlation
CORRELATION_WINDOW_SECONDS = int(os.environ.get("SOC_CORRELATION_WINDOW", "900"))

for _d in (DATA_DIR, FIXTURE_DIR, REPORTS_DIR, EVIDENCE_DIR):
    _d.mkdir(parents=True, exist_ok=True)
